# eBPF session metrics collector

This project collects per-TCP-session metrics using eBPF:

- Packet count / payload size (approximated from send/recv events)
- Session duration
- Inter-session time gap (per client source IP)
- Total session count
- "Request entropy" (entropy of first 64 bytes of TCP payload; binned into 16 buckets by byte % 16)

## What "request entropy" means here

This example computes Shannon entropy over a histogram (`bins[16]`) built from the first 64 bytes of each TCP **request-direction** packet payload:

- Take each payload byte \(b\) (0..255)
- Compute bucket index as \(b \bmod 16\) (equivalent to `b & 0x0f`)
- Increment `bins[idx]`

## Requirements (Linux)

- Linux kernel with BPF enabled (5.x+ recommended)
- clang/llvm
- Go 1.21+

You must run on Linux (native or VM). macOS cannot run Linux eBPF programs.

## Build & run

```bash
make build
sudo ./bin/session-metrics -iface eth0
```

## Output

On each TCP close, the program prints one line with:

- 5-tuple (src/dst ip:port)
- tx/rx bytes, tx/rx event counts (approx packets)
- tx/rx packet counts from `__sk_buff` at TC hook
- tx/rx payload bytes from parsed IPv4/TCP headers
- duration
- gap since last session from same src IP
- request entropy (from `bins[16]` on first 64 payload bytes, request direction)
- total sessions seen so far

