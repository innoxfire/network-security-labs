#!/usr/bin/env python3
"""Lab 4 - Task 1: rebuild the GATT 'Log Data' of the BLE sensors (unencrypted).

Nothing is encrypted, but the log arrives in many small notifications, out of
order and with duplicates. For each connection we:
  1. discover the handle of the 'Log Data' characteristic (UUID below) from the
     Read-By-Type responses (characteristic declarations, 128-bit UUID = 21 B);
  2. collect the Handle-Value-Notifications (opcode 0x1b) on that handle, each
     being 'seq (2 bytes LE) | text';
  3. sort by seq, drop duplicates and join the pieces into the full log.

The flag is in the log of the sensor named ENV-MeetingRoom.

Usage: python gatt_log.py capture.pcap
"""
import re
import sys
from collections import defaultdict
from uuid import UUID

from scapy.all import rdpcap
from scapy.layers.bluetooth import ATT_Hdr, L2CAP_Hdr
from scapy.layers.bluetooth4LE import BTLE

LOG_UUID = UUID("6e400001-b5a3-f393-e0a9-e50e24dc4179").bytes[::-1]  # little-endian on air
READ_BY_TYPE_RSP, NOTIFICATION = 0x09, 0x1b


def att_pdus(packets):
    """(access_address, att_bytes) for every ATT PDU on the ATT channel (CID 4)."""
    for p in packets:
        if ATT_Hdr in p and L2CAP_Hdr in p and p[L2CAP_Hdr].cid == 0x0004:
            data = bytes(p[ATT_Hdr])[: p[L2CAP_Hdr].len]  # strip link-layer padding
            if data:
                yield p[BTLE].access_addr, data


def log_handles(packets):
    """Map each connection to the value handle of its Log Data characteristic."""
    handles = defaultdict(set)
    for aa, att in att_pdus(packets):
        if att[0] != READ_BY_TYPE_RSP or att[1] != 21:  # 21-byte entries = 128-bit UUID
            continue
        for off in range(2, len(att), 21):
            entry = att[off:off + 21]
            if len(entry) == 21 and entry[5:21] == LOG_UUID:
                handles[aa].add(int.from_bytes(entry[3:5], "little"))  # value handle
    return handles


def rebuild(packets, handles):
    """Collect notifications per connection, dedupe by seq, join in order."""
    pieces = defaultdict(dict)
    for aa, att in att_pdus(packets):
        if att[0] != NOTIFICATION or len(att) < 5:
            continue
        handle = int.from_bytes(att[1:3], "little")
        if handle in handles.get(aa, set()):
            seq = int.from_bytes(att[3:5], "little")
            pieces[aa].setdefault(seq, att[5:])  # first copy wins (duplicates ignored)
    return {aa: b"".join(d[s] for s in sorted(d)) for aa, d in pieces.items()}


def main(pcap):
    packets = rdpcap(pcap)
    for aa, text in rebuild(packets, log_handles(packets)).items():
        log = text.decode("utf-8", "replace")
        name = "ENV-MeetingRoom" if "MeetingRoom" in log else "sensor"
        print(f"\n=== connection {aa:#010x} ({name}) ===\n{log}")
        for flag in re.findall(r"netsec\{[^}]+\}", log):
            print("flag:", flag)


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "capture.pcap")
