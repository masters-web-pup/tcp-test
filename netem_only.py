#!/usr/bin/env python3
"""
Standalone Linux kernel tc netem TCP packet-loss benchmark:
- Multi-region RTTs: 80 ms (40ms +/- 5ms OWD) and 274 ms (137ms +/- 10ms OWD)
- Both Warm Persistent TCP and Cold Fresh-Handshake TCP (initcwnd=10)
- Loss sweep: 0.0%, 0.1%, 0.5%, 1.0% over MTU 1500 (MSS 1448 B) at 100 Mbps
- Real kernel-emulated 3-phase bidirectional exchange
- Parallelized across isolated network namespaces (zero cross-talk, ~3x faster)
- Pure Python standard library (zero pip dependencies)
"""
import argparse
import csv
import math
import os
import shutil
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor, as_completed

MTU_MSS = 1448

PAYLOADS = [
    ("payload_44k",   44194),
    ("payload_260k",  259730),
    ("payload_116k",  116302),
    ("payload_319k",  319192),
    ("payload_713k",  712592),
    ("payload_1131k", 1130577),
]

PHASE_PAYLOADS = [
    ("payload_44k",   44194),
    ("payload_116k",  116302),
    ("payload_260k",  259730),
    ("payload_1131k", 1130577),
]

RTT_PROFILES = [
    ("rtt_80ms",   40,  5),   # Intra-continental baseline (80 ms RTT)
    ("rtt_274ms", 137, 10),   # Inter-continental worst-case (274 ms RTT)
]

LOSS_RATES = ["0.0", "0.1", "0.5", "1.0"]

HELPER_CODE = r"""
import socket, struct, sys, time

def recv_exact(conn, n):
    buf = bytearray()
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("Socket closed early")
        buf.extend(chunk)
    return bytes(buf)

def pct(s, p):
    i = p * (len(s) - 1)
    lo = int(i)
    hi = min(lo + 1, len(s) - 1)
    return s[lo] + (i - lo) * (s[hi] - s[lo])

def connect_retry(ip, port, timeout_s=120.0):
    last_err = None
    for _ in range(60):
        try:
            c = socket.create_connection((ip, port), timeout=timeout_s)
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            return c
        except (ConnectionRefusedError, OSError) as e:
            last_err = e
            time.sleep(0.05)
    raise last_err

role, mode, ip, port, nb, rds = (
    sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4]), int(sys.argv[5]), int(sys.argv[6])
)

if role == "srv":
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("0.0.0.0", port))
    s.listen(16)
    if mode == "warm":
        c, _ = s.accept()
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for _ in range(rds + 5):
            sz = struct.unpack("!I", recv_exact(c, 4))[0]
            recv_exact(c, sz)
            c.sendall(b"OK")
        c.close()
    elif mode == "cold":
        for _ in range(rds):
            c, _ = s.accept()
            c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sz = struct.unpack("!I", recv_exact(c, 4))[0]
            recv_exact(c, sz)
            c.sendall(b"OK")
            c.close()
    elif mode == "3phase":
        c, _ = s.accept()
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        for _ in range(rds):
            for _ph in range(3):
                sz = struct.unpack("!I", recv_exact(c, 4))[0]
                recv_exact(c, sz)
                c.sendall(struct.pack("!I", nb) + b"\x5a" * nb)
        c.close()
    s.close()
else:
    p = b"\xab" * nb
    ts = []
    if mode == "warm":
        c = connect_retry(ip, port)
        for _ in range(5):
            c.sendall(struct.pack("!I", nb) + p)
            assert recv_exact(c, 2) == b"OK"
        for _ in range(rds):
            t0 = time.perf_counter()
            c.sendall(struct.pack("!I", nb) + p)
            assert recv_exact(c, 2) == b"OK"
            ts.append((time.perf_counter() - t0) * 1e3)
        c.close()
    elif mode == "cold":
        for _ in range(rds):
            t0 = time.perf_counter()
            c = connect_retry(ip, port)
            c.sendall(struct.pack("!I", nb) + p)
            assert recv_exact(c, 2) == b"OK"
            c.close()
            ts.append((time.perf_counter() - t0) * 1e3)
    elif mode == "3phase":
        c = connect_retry(ip, port)
        for _ in range(rds):
            t0 = time.perf_counter()
            for _ph in range(3):
                c.sendall(struct.pack("!I", nb) + p)
                sz = struct.unpack("!I", recv_exact(c, 4))[0]
                assert sz == nb
                recv_exact(c, sz)
            ts.append((time.perf_counter() - t0) * 1e3)
        c.close()
    ts.sort()
    print(f"{pct(ts,0.50):.2f},{pct(ts,0.75)-pct(ts,0.25):.2f},{pct(ts,0.95):.2f}")
"""


def run_cmd(cmd, check=True):
    return subprocess.run(cmd, check=check, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def build_netem_cmd(ns, dev, delay_ms, jitter_ms, bw_mbit, loss_pct):
    cmd = [
        "ip", "netns", "exec", ns, "tc", "qdisc", "replace", "dev", dev,
        "root", "netem", "delay", f"{delay_ms}ms", f"{jitter_ms}ms",
    ]
    if os.path.exists("/usr/lib/tc/normal.dist"):
        cmd += ["distribution", "normal"]
    cmd += ["rate", f"{bw_mbit}mbit", "limit", "10000"]
    if float(loss_pct) > 0.0:
        cmd += ["loss", f"{loss_pct}%"]
    return cmd


def run_netns_transfer(ns_tx, ns_rx, dst_ip, port, mode, nbytes, rounds):
    srv = subprocess.Popen(
        ["ip", "netns", "exec", ns_rx, sys.executable, "-c", HELPER_CODE,
         "srv", mode, dst_ip, str(port), str(nbytes), str(rounds)]
    )
    time.sleep(0.10)
    try:
        out = run_cmd(
            ["ip", "netns", "exec", ns_tx, sys.executable, "-c", HELPER_CODE,
             "cli", mode, dst_ip, str(port), str(nbytes), str(rounds)]
        ).stdout.strip()
    finally:
        try:
            srv.wait(timeout=180)
        except subprocess.TimeoutExpired:
            srv.kill()
            srv.wait()
    med, iqr, p95 = [float(x) for x in out.split(",")]
    return med, iqr, p95


def setup_pair(wid):
    ns_tx, ns_rx = f"ns_tx_{wid}", f"ns_rx_{wid}"
    v_tx, v_rx = f"veth_tx_{wid}", f"veth_rx_{wid}"
    subnet = f"10.200.{wid + 1}"
    ip_tx, ip_rx = f"{subnet}.1", f"{subnet}.2"

    for ns in (ns_tx, ns_rx):
        run_cmd(["ip", "netns", "del", ns], check=False)
        run_cmd(["ip", "netns", "add", ns])
    run_cmd(["ip", "link", "add", v_tx, "type", "veth", "peer", "name", v_rx])
    run_cmd(["ip", "link", "set", v_tx, "netns", ns_tx])
    run_cmd(["ip", "link", "set", v_rx, "netns", ns_rx])
    run_cmd(["ip", "netns", "exec", ns_tx, "ip", "addr", "add", f"{ip_tx}/24", "dev", v_tx])
    run_cmd(["ip", "netns", "exec", ns_rx, "ip", "addr", "add", f"{ip_rx}/24", "dev", v_rx])
    run_cmd(["ip", "netns", "exec", ns_tx, "ip", "link", "set", "lo", "up"])
    run_cmd(["ip", "netns", "exec", ns_rx, "ip", "link", "set", "lo", "up"])
    run_cmd(["ip", "netns", "exec", ns_tx, "ip", "link", "set", v_tx, "mtu", "1500", "up"])
    run_cmd(["ip", "netns", "exec", ns_rx, "ip", "link", "set", v_rx, "mtu", "1500", "up"])
    run_cmd([
        "ip", "netns", "exec", ns_tx, "ip", "route", "replace", f"{subnet}.0/24",
        "dev", v_tx, "proto", "kernel", "scope", "link", "src", ip_tx, "initcwnd", "10",
    ])
    # Ensure TCP buffers exceed 100 Mbps x 274 ms BDP (~3.43 MiB)
    for ns in (ns_tx, ns_rx):
        for kv in (
            "net.core.rmem_max=16777216",
            "net.core.wmem_max=16777216",
            "net.ipv4.tcp_rmem=4096 131072 16777216",
            "net.ipv4.tcp_wmem=4096 131072 16777216",
        ):
            run_cmd(["ip", "netns", "exec", ns, "sysctl", "-qw", kv], check=False)
    return ns_tx, ns_rx, v_tx, v_rx, ip_rx


def teardown_pair(ns_tx, ns_rx):
    run_cmd(["ip", "netns", "del", ns_tx], check=False)
    run_cmd(["ip", "netns", "del", ns_rx], check=False)


def run_loss_worker(wid, loss_str, rounds, phase_rounds):
    ns_tx, ns_rx, v_tx, v_rx, ip_rx = setup_pair(wid)
    rows = []
    phase_rows = []
    port = 19100 + wid * 1000
    try:
        for rtt_tag, owd, jit in RTT_PROFILES:
            rtt_ms = 2 * owd
            run_cmd(build_netem_cmd(ns_tx, v_tx, owd, jit, 100, loss_str))
            run_cmd(build_netem_cmd(ns_rx, v_rx, owd, jit, 100, loss_str))
            for mode in ("warm", "cold"):
                ssai = "0" if mode == "warm" else "1"
                run_cmd(
                    ["ip", "netns", "exec", ns_tx, "sysctl", "-qw", f"net.ipv4.tcp_slow_start_after_idle={ssai}"],
                    check=False,
                )
                for tag, nbytes in PAYLOADS:
                    port += 1
                    med, iqr, p95 = run_netns_transfer(ns_tx, ns_rx, ip_rx, port, mode, nbytes, rounds)
                    rows.append({
                        "rtt_profile": rtt_tag, "rtt_ms": rtt_ms, "tcp_mode": mode,
                        "loss_pct": float(loss_str), "tag": tag, "bytes": nbytes,
                        "mss": math.ceil(nbytes / MTU_MSS), "rounds": rounds,
                        "med_ms": round(med, 2), "iqr_ms": round(iqr, 2), "p95_ms": round(p95, 2),
                    })
                    print(f"[{rtt_tag:9s} {mode:4s} loss={loss_str}%] {tag:14s}: Med={med:7.1f} ms  p95={p95:7.1f} ms", flush=True)

            if loss_str in ("0.0", "0.5"):
                run_cmd(
                    ["ip", "netns", "exec", ns_tx, "sysctl", "-qw", "net.ipv4.tcp_slow_start_after_idle=0"],
                    check=False,
                )
                for tag, nbytes in PHASE_PAYLOADS:
                    port += 1
                    med, iqr, p95 = run_netns_transfer(ns_tx, ns_rx, ip_rx, port, "3phase", nbytes, phase_rounds)
                    phase_rows.append({
                        "rtt_profile": rtt_tag, "rtt_ms": rtt_ms, "loss_pct": float(loss_str),
                        "tag": tag, "bytes": nbytes, "mss": math.ceil(nbytes / MTU_MSS),
                        "rounds": phase_rounds,
                        "med_ms": round(med, 2), "iqr_ms": round(iqr, 2), "p95_ms": round(p95, 2),
                    })
                    print(f"[3PHASE   {rtt_tag:9s} loss={loss_str}%] {tag:14s}: Med={med:7.1f} ms  p95={p95:7.1f} ms", flush=True)
    finally:
        teardown_pair(ns_tx, ns_rx)
    return rows, phase_rows


def write_summary(rows, out_summary):
    by_key = {(r["rtt_ms"], r["tcp_mode"], r["loss_pct"], r["tag"]): r for r in rows}
    summary = []
    for _, owd, _ in RTT_PROFILES:
        rtt_ms = 2 * owd
        for mode in ("warm", "cold"):
            for loss_s in LOSS_RATES:
                loss = float(loss_s)
                base = by_key.get((rtt_ms, mode, loss, "payload_116k"))
                heavy = by_key.get((rtt_ms, mode, loss, "payload_1131k"))
                if base and heavy and base["med_ms"] > 0 and base["p95_ms"] > 0:
                    summary.append({
                        "rtt_ms": rtt_ms, "tcp_mode": mode, "loss_pct": loss,
                        "p116k_med_ms": base["med_ms"], "p116k_p95_ms": base["p95_ms"],
                        "p1131k_med_ms": heavy["med_ms"], "p1131k_p95_ms": heavy["p95_ms"],
                        "med_speedup_x": round(heavy["med_ms"] / base["med_ms"], 2),
                        "p95_speedup_x": round(heavy["p95_ms"] / base["p95_ms"], 2),
                    })
    if summary:
        with open(out_summary, "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(summary[0].keys()))
            w.writeheader()
            w.writerows(summary)
    return summary


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=50)
    ap.add_argument("--phase-rounds", type=int, default=20)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--out", default="netem_warm_cold.csv")
    ap.add_argument("--out-summary", default="netem_summary_speedups.csv")
    ap.add_argument("--out-3phase", default="netem_3phase_exchange.csv")
    args = ap.parse_args()

    if os.geteuid() != 0 or not shutil.which("ip") or not shutil.which("tc"):
        sys.exit("ERROR: Must run as root on Linux with iproute2 and tc netem.")

    t0 = time.time()
    all_rows, all_phase = [], []
    with ThreadPoolExecutor(max_workers=max(1, min(args.workers, len(LOSS_RATES)))) as pool:
        futs = [
            pool.submit(run_loss_worker, idx, loss_s, args.rounds, args.phase_rounds)
            for idx, loss_s in enumerate(LOSS_RATES)
        ]
        for fut in as_completed(futs):
            r_list, p_list = fut.result()
            all_rows.extend(r_list)
            all_phase.extend(p_list)

    all_rows.sort(key=lambda r: (r["rtt_ms"], r["loss_pct"], 0 if r["tcp_mode"] == "warm" else 1, r["bytes"]))
    all_phase.sort(key=lambda r: (r["rtt_ms"], r["loss_pct"], r["bytes"]))

    with open(args.out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(all_rows[0].keys()))
        w.writeheader()
        w.writerows(all_rows)
    with open(args.out_3phase, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(all_phase[0].keys()))
        w.writeheader()
        w.writerows(all_phase)

    summary = write_summary(all_rows, args.out_summary)
    print(f"\n=== COMPLETED IN {(time.time() - t0)/60.0:.1f} MIN ===")
    print("=== SPEEDUP SUMMARY (payload_1131k / payload_116k) ===")
    for s in summary:
        print(
            f"RTT={s['rtt_ms']:3d}ms {s['tcp_mode']:4s} loss={s['loss_pct']:.1f}% -> "
            f"Med={s['med_speedup_x']:.2f}x ({s['p116k_med_ms']:.1f} vs {s['p1131k_med_ms']:.1f} ms) | "
            f"p95={s['p95_speedup_x']:.2f}x ({s['p116k_p95_ms']:.1f} vs {s['p1131k_p95_ms']:.1f} ms)"
        )


if __name__ == "__main__":
    main()
