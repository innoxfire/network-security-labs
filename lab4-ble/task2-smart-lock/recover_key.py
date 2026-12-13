#!/usr/bin/env python3
"""Lab 4 - Task 2 (analysis): recover the lock's 11-byte keystream from the capture.

Each command/status frame is 11 bytes XOR-ed with a fixed per-lock key:
    plaintext = op(1) | counter(2 LE) | challenge(4) | crc32(op|counter|challenge)(4 LE)
    frame     = plaintext XOR key

The key is not a MAC: because it is a fixed keystream, any frame whose plaintext
we know reveals it. The status frames are perfect known plaintext: op = 0x00
(success), the counter is the last read value + 1, the challenge is the one the
lock just sent, and the CRC-32 we can compute ourselves.

Usage: python recover_key.py capture.pcap
"""
import sys
import zlib
from scapy.all import rdpcap
from scapy.layers.bluetooth import ATT_Hdr

COUNTER_H, CHALLENGE_H, COMMAND_H, STATUS_H = 0x1a, 0x12, 0x15, 0x17


def frame(op, counter, challenge):
    body = bytes([op]) + counter.to_bytes(2, "little") + challenge
    return body + (zlib.crc32(body) & 0xffffffff).to_bytes(4, "little")


def main(pcap):
    counter = challenge = None
    for p in rdpcap(pcap):
        if ATT_Hdr not in p:
            continue
        att = bytes(p[ATT_Hdr])
        op = att[0]
        if op == 0x0b:                         # Read Response: the command counter
            counter = int.from_bytes(att[1:3], "little")
        elif op == 0x1b:                       # Notification
            handle, value = int.from_bytes(att[1:3], "little"), att[3:]
            if handle == CHALLENGE_H:
                challenge = value              # 4-byte challenge
            elif handle == STATUS_H and len(value) == 11 and challenge is not None:
                # Known status plaintext -> XOR with ciphertext gives the keystream.
                plain = frame(0x00, counter + 1, challenge)  # app uses counter + 1
                key = bytes(c ^ p_ for c, p_ in zip(value, plain))
                print("keystream:", key.hex())
                return


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "capture.pcap")
