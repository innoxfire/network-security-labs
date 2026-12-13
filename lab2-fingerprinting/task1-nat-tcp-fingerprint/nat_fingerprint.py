#!/usr/bin/env python3
"""Lab 2 - Task 1: find every connection of the PC that logged in to /admin/login.

All PCs share one public IP (behind a NAT), so we tell them apart by their TCP
stack. Two independent fingerprints agree here and both isolate the admin's PC:

  1. SYN signature  : initial TTL, window, MSS, window scale and TCP option order.
  2. TCP timestamp clock : TSval = hz * t + offset. Every connection of one host
     lies on the same line; the offset (set at boot) differs between hosts.

Each HTTP request carries 'X-Trace: <n>-<6 hex>' (n = 1..8). We take the pieces
of the admin's PC, sort them by n and join them into the 48-hex flag token.

Usage: python nat_fingerprint.py capture.pcap
"""
import re
import subprocess
import sys


def tshark(pcap, display_filter, fields):
    cmd = ["tshark", "-r", pcap, "-Y", display_filter, "-T", "fields"]
    for f in fields:
        cmd += ["-e", f]
    out = subprocess.run(cmd, capture_output=True, text=True, check=True).stdout
    return [line.split("\t") for line in out.splitlines() if line]


def fit_hz(points):
    """Least-squares slope (hz) of TSval = hz * t + offset over (t, tsval)."""
    n = len(points)
    sx = sum(t for t, _ in points)
    sy = sum(v for _, v in points)
    sxx = sum(t * t for t, _ in points)
    sxy = sum(t * v for t, v in points)
    return (n * sxy - sx * sy) / (n * sxx - sx * sx)


def median(xs):
    xs = sorted(xs)
    return xs[len(xs) // 2]


def main(pcap):
    # SYN signature of each stream (client -> server SYN).
    sig = {}
    for stream, ttl, win, mss, ws, order in tshark(
        pcap, "tcp.flags.syn==1 && tcp.flags.ack==0",
        ["tcp.stream", "ip.ttl", "tcp.window_size_value",
         "tcp.options.mss_val", "tcp.options.wscale.shift", "tcp.option_kind"]):
        sig[stream] = (ttl, win, mss, ws, order)

    # Client-side timestamps (t, TSval) per stream.
    clock = {}
    for stream, t, tsval in tshark(
        pcap, "ip.src==198.51.100.7 && tcp.options.timestamp.tsval",
        ["tcp.stream", "frame.time_relative", "tcp.options.timestamp.tsval"]):
        clock.setdefault(stream, []).append((float(t), int(tsval)))

    # X-Trace piece and admin flag of each HTTP request.
    xtrace, admin_stream = {}, None
    for stream, uri, headers in tshark(
            pcap, "http.request", ["tcp.stream", "http.request.uri", "http.request.line"]):
        m = re.search(r"X-Trace:\s*(\d)-([0-9a-fA-F]{6})", headers, re.IGNORECASE)
        if m:
            xtrace[stream] = (int(m.group(1)), m.group(2).lower())
        if uri == "/admin/login":
            admin_stream = stream

    # 1) Keep streams that share the admin's SYN signature (candidate PCs).
    same_sig = [s for s in sig if sig[s] == sig[admin_stream] and s in clock]

    # 2) Confirm with the clock. These streams share one OS, hence one tick rate:
    #    fit hz over all their points together (a wide, accurate time baseline).
    #    The offset (tsval at t=0) is set at boot and so is constant per host.
    hz = fit_hz([p for s in same_sig for p in clock[s]])
    offset = {s: median([v - hz * t for t, v in clock[s]]) for s in same_sig}

    # The admin's PC = the streams whose clock offset matches the admin login's.
    admin_pc = [s for s in same_sig if abs(offset[s] - offset[admin_stream]) < 2000]

    # 3) Rebuild the token from the X-Trace pieces (n = 1..8).
    pieces = {}
    for s in admin_pc:
        if s in xtrace:
            n, hexval = xtrace[s]
            pieces[n] = hexval
    token = "".join(pieces[n] for n in range(1, 9))

    print(f"admin login stream : {admin_stream}")
    print(f"admin SYN signature: {sig[admin_stream]}")
    print(f"clock              : hz={hz:.3f}")
    print(f"admin PC streams   : {len(admin_pc)} of {len(same_sig)} with that signature")
    print(f"flag               : netsec{{{token}}}")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "capture.pcap")
