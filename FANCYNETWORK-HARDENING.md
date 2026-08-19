# FancyNetwork Sonar 2.1.50 Hardened

Base: Sonar/Tinypx 2.1.50 source snapshot supplied by the user.

Hardening applied:
- Bounded login queue (default 2048 unique IPs) to cap retained channel state during bursts.
- ThreadLocalRandom verification hot path to remove shared Random contention.
- Blacklist disabled-mode no longer retains attacker-controlled score entries; score updates saturate safely.
- Transfer destination sanitization/fallback for legacy NUL-suffixed handshake hostnames and invalid ports.
- XCord redirects disabled, response body capped, strict literal-IP parser, combined blacklist capped.
- XDP incremental sync avoids re-writing the entire kernel map and avoids attacker-sized temporary copies.
- Axiom bounded reconnect-rate cache (500k) and blacklist cache (1m).
- Axiom LongAdder/Atomic statistics and atomic bandwidth counters.
- Volatile attack-state visibility.
- Re-enabled conservative 40-tick slow/stall verification.
- Atomic per-IP blacklist score updates; one blacklist transition event per threshold crossing.
- Axiom zero-copy VarInt framing hot path.
- Tinypx transaction sequencing, randomized verification flow, packet bundling, PlayerClock, protocol/vehicle checks retained.
- Randomized transaction sequence starting offset.
- XDP switched from nonexistent libc bpf() export to Linux syscall(SYS_bpf, ...), x86_64/aarch64/riscv64.
- XCord cloud requires HTTPS, validates/caps downloaded IP data.
- Metrics remote push requires HTTPS (HTTP allowed only on loopback).
- Safer Geyser transfer pipeline cleanup.
- Log/control-character hardening for tab-complete injection failure reasons.

GPL-3.0 obligations from Sonar remain applicable.
