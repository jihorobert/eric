package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"flag"
	"fmt"
	"log"
	"math"
	"net"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"github.com/cilium/ebpf/perf"
)

// bpf2go로 eBPF C 코드를 컴파일해 Go 바인딩을 생성한다.
// - clang/llvm가 필요하고, 생성물은 `bpf_*` 파일들로 떨어진다.
// - eBPF 쪽 구조체 레이아웃을 Go에서도 그대로 읽기 때문에(퍼프 이벤트 샘플 decode),
//   필드 순서/패딩/정렬을 바꾸면 사용자 공간 디코딩이 깨질 수 있다.
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall" bpf ./bpf/session_metrics.bpf.c -- -I.

const bins = 16

// sessionEvent는 커널(eBPF)에서 perf 이벤트로 올린 `struct session_event`와 1:1 대응한다.
// LittleEndian 디코딩을 쓰는 이유는 eBPF가 러너(대부분 x86_64 리눅스)에서 little-endian이기 때문이며,
// 커널/아키텍처가 달라지면 이 가정이 깨질 수 있다.
type sessionEvent struct {
	StartNs         uint64
	EndNs           uint64
	DurationNs      uint64
	GapNs           uint64
	SaddrV4         uint32
	DaddrV4         uint32
	Sport           uint16
	Dport           uint16
	TxPackets       uint64
	RxPackets       uint64
	TxPayloadBytes  uint64
	RxPayloadBytes  uint64
	Bins            [bins]uint32
	TotalSess       uint64
}

func v4(u uint32) net.IP {
	// eBPF에서 읽어온 IPv4 주소(네트워크 바이트 오더)를 사람이 읽는 형태로 바꾼다.
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, u)
	return net.IP(b)
}

func nsToDuration(ns uint64) time.Duration {
	return time.Duration(ns) * time.Nanosecond
}

// shannonEntropyCounts는 bins(히스토그램)로부터 Shannon entropy를 계산한다.
// 여기서 bins는 "요청 방향" TCP payload의 일부(예: 최초 64B)의 바이트를
// 16개 버킷(byte % 16)에 누적한 값이므로, 암호화/압축/난수에 가까울수록 엔트로피가 커진다.
func shannonEntropyCounts(counts []uint32) float64 {
	var total uint64
	for _, c := range counts {
		total += uint64(c)
	}
	if total == 0 {
		return 0
	}
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(total)
		h -= p * math.Log2(p)
	}
	return h
}

func main() {
	log.SetFlags(0)

	iface := flag.String("iface", "eth0", "network interface to attach TCX ingress to (e.g. eth0)")
	flag.Parse()

	if os.Geteuid() != 0 {
		// TC/TCX attach, BPF map/program load 등은 보통 CAP_BPF/CAP_NET_ADMIN이 필요하다.
		log.Fatalf("must run as root (sudo)")
	}

	ifi, err := net.InterfaceByName(*iface)
	if err != nil {
		log.Fatalf("lookup interface %q: %v", *iface, err)
	}

	objs := bpfObjects{}
	if err := loadBpfObjects(&objs, nil); err != nil {
		log.Fatalf("load bpf objects: %v", err)
	}
	defer objs.Close()

	// TCX ingress에 eBPF 프로그램을 붙인다.
	// - ingress는 NIC로 "들어오는" 패킷 기준이며, 세션의 양방향 트래픽을 보기 위해서는
	//   reverse key(반대 5-tuple) 조회로 같은 세션을 매칭한다(eBPF 쪽 로직 참고).
	lnk, err := link.AttachTCX(link.TCXOptions{
		Interface: ifi.Index,
		Program:   objs.TcIngress,
		Attach:    ebpf.AttachTCXIngress,
	})
	if err != nil {
		log.Fatalf("attach tcx ingress on %s (ifindex=%d): %v", ifi.Name, ifi.Index, err)
	}
	defer lnk.Close()

	// eBPF에서 perf 이벤트로 올린 session_event를 사용자 공간에서 읽는다.
	// 버퍼가 작으면 LostSamples가 늘 수 있다(트래픽이 많은 환경에서 특히).
	rd, err := perf.NewReader(objs.Events, 1<<20)
	if err != nil {
		log.Fatalf("perf reader: %v", err)
	}
	defer rd.Close()

	log.Printf("listening on %s... (prints on TCP FIN/RST)", ifi.Name)

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	go func() {
		<-sigCh
		// Read()를 깨우기 위해 reader를 닫는다.
		_ = rd.Close()
	}()

	for {
		rec, err := rd.Read()
		if err != nil {
			if errors.Is(err, perf.ErrClosed) {
				return
			}
			log.Printf("read perf: %v", err)
			continue
		}
		if rec.LostSamples != 0 {
			// 이벤트가 유실되면 세션 집계값이 "일부 누락"될 수 있다.
			log.Printf("lost %d samples", rec.LostSamples)
			continue
		}

		var ev sessionEvent
		if err := binary.Read(bytes.NewReader(rec.RawSample), binary.LittleEndian, &ev); err != nil {
			log.Printf("decode event: %v", err)
			continue
		}

		ent := shannonEntropyCounts(ev.Bins[:])
		fmt.Printf(
			"%s:%d -> %s:%d  tx_pkts=%d rx_pkts=%d  tx_payload=%dB rx_payload=%dB  dur=%s gap=%s  req_entropy=%.3f  total_sessions=%d\n",
			v4(ev.SaddrV4).String(), ev.Sport,
			v4(ev.DaddrV4).String(), ev.Dport,
			ev.TxPackets, ev.RxPackets,
			ev.TxPayloadBytes, ev.RxPayloadBytes,
			nsToDuration(ev.DurationNs), nsToDuration(ev.GapNs),
			ent,
			ev.TotalSess,
		)
	}
}

