#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_core_read.h>
#include <linux/in.h>
#include <linux/ip.h>
#include <linux/if_ether.h>
#include <linux/tcp.h>

char LICENSE[] SEC("license") = "Dual BSD/GPL";

#define BINS 16
#define ENTROPY_BYTES 64

// 세션 키(IPv4 4-tuple).
// - 방향성이 있는 키이므로(클라이언트->서버, 서버->클라이언트),
//   역방향(rev) 키도 같이 만들어서 같은 세션을 양방향으로 매칭한다.
struct session_key {
    __u32 saddr_v4;
    __u32 daddr_v4;
    __u16 sport;
    __u16 dport;
};

// 세션 누적 상태(맵 value).
// - start_ns: 최초 SYN 시각(세션 시작)
// - last_ns: 마지막으로 관측한 패킷 시각(현재는 참고용)
// - tx/rx_*: ingress 훅에서 본 패킷을 4-tuple 매칭으로 tx(정방향)/rx(역방향)로 나눠 카운팅
// - bins: "요청 방향(정방향)" payload 일부의 바이트 분포(16버킷)
struct session_val {
    __u64 start_ns;
    __u64 last_ns;

    __u32 saddr_v4;
    __u32 daddr_v4;
    __u16 sport;
    __u16 dport;

    __u64 tx_packets;
    __u64 rx_packets;
    __u64 tx_payload_bytes;
    __u64 rx_payload_bytes;

    // 요청 방향 payload의 첫 ENTROPY_BYTES 바이트를 대상으로,
    // byte % 16 (== byte & 0x0f) 버킷에 누적한 히스토그램.
    // 사용자 공간에서 이 히스토그램으로 Shannon entropy를 계산한다.
    __u32 bins[BINS];
};

// 사용자 공간으로 올릴 이벤트.
// Go의 `sessionEvent`와 구조체 레이아웃이 맞아야 하므로
// 필드 추가/순서 변경 시 사용자 공간도 함께 수정해야 한다.
struct session_event {
    __u64 start_ns;
    __u64 end_ns;
    __u64 duration_ns;
    __u64 gap_ns;

    __u32 saddr_v4;
    __u32 daddr_v4;
    __u16 sport;
    __u16 dport;

    __u64 tx_packets;
    __u64 rx_packets;
    __u64 tx_payload_bytes;
    __u64 rx_payload_bytes;

    __u32 bins[BINS];

    __u64 total_sessions;
};

// 활성 세션 상태를 보관하는 LRU 해시.
// - 트래픽이 많은 환경에서 무한정 커지는 것을 막기 위해 LRU를 사용한다.
// - eviction(축출)될 수 있으므로, 장시간 세션은 누락될 수 있다(데모/샘플 목적).
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, struct session_key);
    __type(value, struct session_val);
} sessions SEC(".maps");

// "같은 src IPv4" 기준으로 직전 세션 close 시각을 저장해 gap(세션 간 간격)을 계산한다.
// NAT/프록시 환경에서는 여러 클라이언트가 한 src로 뭉칠 수 있으니 해석에 주의.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __uint(max_entries, 65536);
    __type(key, __u32);   // src IPv4
    __type(value, __u64); // last close time
} last_close_by_src SEC(".maps");

// 전체 종료된 세션 카운터(단일 슬롯).
// ARRAY[0]를 쓰는 이유는 단순하고, 사용자 공간에서 읽기/리셋도 쉽기 때문이다.
struct {
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} total_sessions SEC(".maps");

// 사용자 공간으로 이벤트를 내보내는 perf event array.
struct {
    __uint(type, BPF_MAP_TYPE_PERF_EVENT_ARRAY);
} events SEC(".maps");

static __always_inline int parse_tcp4(struct __sk_buff *skb, struct session_key *fwd, struct session_key *rev,
                                      __u32 *payload_off, __u32 *payload_len, __u8 *tcp_flags) {
    __u32 off = 0;

    // TC ingress 훅에서는 skb에서 직접 안전하게(bytes load) 읽어야 한다.
    // Verifier 때문에 포인터 연산/직접 참조를 최소화하고 bpf_skb_load_bytes를 사용한다.
    struct ethhdr eth;
    if (bpf_skb_load_bytes(skb, off, &eth, sizeof(eth)) < 0)
        return -1;
    off += sizeof(eth);

    if (bpf_ntohs(eth.h_proto) != ETH_P_IP)
        return -1;

    struct iphdr iph;
    if (bpf_skb_load_bytes(skb, off, &iph, sizeof(iph)) < 0)
        return -1;
    if (iph.version != 4)
        return -1;
    if (iph.protocol != IPPROTO_TCP)
        return -1;

    // IPv4 헤더 길이(IHL)는 32-bit word 단위이므로 *4 바이트로 환산한다.
    __u32 ihl = (__u32)iph.ihl * 4;
    if (ihl < sizeof(struct iphdr))
        return -1;

    __u32 ip_tot_len = (__u32)bpf_ntohs(iph.tot_len);
    __u32 l4_off = off + ihl;

    struct tcphdr th;
    if (bpf_skb_load_bytes(skb, l4_off, &th, sizeof(th)) < 0)
        return -1;

    // TCP doff도 32-bit word 단위.
    __u32 doff = (__u32)th.doff * 4;
    if (doff < sizeof(struct tcphdr))
        return -1;

    __u32 pl_off = l4_off + doff;
    __u32 hdrs = ihl + doff;
    __u32 pl_len = 0;
    if (ip_tot_len > hdrs)
        pl_len = ip_tot_len - hdrs;

    // 정방향 키(패킷 방향 그대로)와 역방향 키를 동시에 만든다.
    // - th.source/dest는 네트워크 바이트 오더이므로 host 오더로 변환한다.
    fwd->saddr_v4 = iph.saddr;
    fwd->daddr_v4 = iph.daddr;
    fwd->sport = bpf_ntohs(th.source);
    fwd->dport = bpf_ntohs(th.dest);

    rev->saddr_v4 = iph.daddr;
    rev->daddr_v4 = iph.saddr;
    rev->sport = bpf_ntohs(th.dest);
    rev->dport = bpf_ntohs(th.source);

    *payload_off = pl_off;
    *payload_len = pl_len;

    // TCP 플래그는 사용자 공간으로 넘길 필요가 없지만,
    // 빠르게 분기하기 위해 bitmask로 정리한다.
    __u8 flags = 0;
    flags |= (th.fin ? 0x01 : 0);
    flags |= (th.syn ? 0x02 : 0);
    flags |= (th.rst ? 0x04 : 0);
    flags |= (th.psh ? 0x08 : 0);
    flags |= (th.ack ? 0x10 : 0);
    flags |= (th.urg ? 0x20 : 0);
    *tcp_flags = flags;

    return 0;
}

static __always_inline void update_bins(struct __sk_buff *skb, __u32 payload_off, __u32 payload_len, __u32 bins[BINS]) {
    __u32 n = payload_len;
    if (n > ENTROPY_BYTES)
        n = ENTROPY_BYTES;

    // Verifier가 루프 경계를 증명할 수 있도록 ENTROPY_BYTES는 상수이고,
    // 루프는 unroll 대상으로 만든다(최대 64회).
    #pragma unroll
    for (int i = 0; i < ENTROPY_BYTES; i++) {
        if ((__u32)i >= n)
            break;
        __u8 b = 0;
        if (bpf_skb_load_bytes(skb, payload_off + (__u32)i, &b, 1) < 0)
            break;
        // (0..255) % 16과 동일하지만, bitmask가 더 싸다.
        __u32 idx = (__u32)(b & 0x0f);
        __sync_fetch_and_add(&bins[idx], 1);
    }
}

static __always_inline void maybe_emit_close(struct __sk_buff *skb, struct session_key *key, struct session_val *sv, __u64 now) {
    struct session_event ev = {};
    ev.start_ns = sv->start_ns;
    ev.end_ns = now;
    ev.duration_ns = now - sv->start_ns;
    ev.saddr_v4 = sv->saddr_v4;
    ev.daddr_v4 = sv->daddr_v4;
    ev.sport = sv->sport;
    ev.dport = sv->dport;
    ev.tx_packets = sv->tx_packets;
    ev.rx_packets = sv->rx_packets;
    ev.tx_payload_bytes = sv->tx_payload_bytes;
    ev.rx_payload_bytes = sv->rx_payload_bytes;
    __builtin_memcpy(ev.bins, sv->bins, sizeof(ev.bins));

    // gap은 "직전 close 시각"과 "이번 세션 start 시각" 차이로 정의한다.
    // close 이전에 시작한 세션(시계가 뒤틀린 경우)을 방지하기 위해 start_ns 이상일 때만 계산.
    __u64 gap = 0;
    __u64 *lastp = bpf_map_lookup_elem(&last_close_by_src, &ev.saddr_v4);
    if (lastp && *lastp <= ev.start_ns)
        gap = ev.start_ns - *lastp;
    ev.gap_ns = gap;
    bpf_map_update_elem(&last_close_by_src, &ev.saddr_v4, &now, BPF_ANY);

    __u32 z = 0;
    __u64 *totp = bpf_map_lookup_elem(&total_sessions, &z);
    __u64 tot = 0;
    if (totp) {
        tot = *totp + 1;
        bpf_map_update_elem(&total_sessions, &z, &tot, BPF_ANY);
    }
    ev.total_sessions = tot;

    // 커널 -> 사용자 공간 이벤트 전달.
    bpf_perf_event_output(skb, &events, BPF_F_CURRENT_CPU, &ev, sizeof(ev));
    // close 이벤트를 한 번만 내보내기 위해 세션 상태를 삭제한다.
    bpf_map_delete_elem(&sessions, key);
}

SEC("tc")
int tc_ingress(struct __sk_buff *skb) {
    struct session_key fwd = {}, rev = {};
    __u32 payload_off = 0, payload_len = 0;
    __u8 flags = 0;
    if (parse_tcp4(skb, &fwd, &rev, &payload_off, &payload_len, &flags) < 0)
        return 1;

    __u64 now = bpf_ktime_get_ns();

    // 최초 SYN(SYN=1, ACK=0)에서 세션을 시작한다.
    // - 핸드셰이크 중간 단계(SYN/ACK 등)는 제외해서 중복 생성을 피한다.
    if ((flags & 0x02) && !(flags & 0x10)) {
        struct session_val sv = {};
        sv.start_ns = now;
        sv.last_ns = now;
        sv.saddr_v4 = fwd.saddr_v4;
        sv.daddr_v4 = fwd.daddr_v4;
        sv.sport = fwd.sport;
        sv.dport = fwd.dport;
        bpf_map_update_elem(&sessions, &fwd, &sv, BPF_ANY);
    }

    // 기존 세션을 찾고(정방향 -> 역방향 순), 패킷을 누적한다.
    // - ingress 훅 하나만으로 양방향을 보기 위해 reverse key 매칭을 사용한다.
    struct session_val *sv = bpf_map_lookup_elem(&sessions, &fwd);
    bool is_fwd = true;
    if (!sv) {
        sv = bpf_map_lookup_elem(&sessions, &rev);
        is_fwd = false;
    }
    if (!sv)
        return 1;

    sv->last_ns = now;

    if (is_fwd) {
        sv->tx_packets += 1;
        sv->tx_payload_bytes += payload_len;
        if (payload_len > 0)
            update_bins(skb, payload_off, payload_len, sv->bins);
    } else {
        sv->rx_packets += 1;
        sv->rx_payload_bytes += payload_len;
    }

    // FIN 또는 RST가 관측되면 세션을 종료 처리하고 이벤트를 내보낸다.
    // - 정상 종료(FIN)뿐 아니라 비정상 종료(RST)도 포함한다.
    if ((flags & 0x01) || (flags & 0x04)) {
        struct session_key *k = is_fwd ? &fwd : &rev;
        maybe_emit_close(skb, k, sv, now);
    }

    return 1;
}

