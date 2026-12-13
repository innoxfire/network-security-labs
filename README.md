# Network Security — Lab Solutions

Code for the four laboratory activities of the Network Security course
(University of Cagliari, A.Y. 2026-2027). Each lab has its own folder, and each
task a dedicated sub-folder with the essential, commented solution.

## Structure

| Lab | Topic | Tasks |
|-----|-------|-------|
| [lab1-network-architectures](lab1-network-architectures) | Network architectures | TCP line server · HTTP mini API · HTTPS/TLS/mTLS · HTTP/3 (QUIC) · Tor onion service |
| [lab2-fingerprinting](lab2-fingerprinting) | Fingerprinting | NAT de-anonymisation (TCP stack) · malware detection (JA4) |
| [lab3-wifi-security](lab3-wifi-security) | Wi-Fi security | WPA2-PSK cracking · KRACK nonce reuse |
| [lab4-ble](lab4-ble) | Bluetooth Low Energy | GATT log reassembly · smart-lock forgery |

## Flags

| Task | Flag |
|------|------|
| Lab1 · TCP line server | `netsec{0n3_l1n3_4t_4_t1m3_07bb699d}` |
| Lab1 · HTTP mini API | `netsec{1m_4_t34p0t_418_93c175a2}` |
| Lab1 · HTTPS / mTLS | `netsec{mTLS_wh0_4r3_y0u_9eaea313}` |
| Lab1 · HTTP/3 QUIC | `netsec{UDP_bu7_w1th_f33l1ng5_0ea07dbb}` |
| Lab1 · Onion service | `netsec{h1dd3n_bu7_n0t_f0rg0tt3n_07afbc43}` |
| Lab2 · Who is behind the NAT? | `netsec{e90ec1f216e42a85386d260eef9ddbfb6b55eb5efac2fde3}` |
| Lab2 · Which app calls home? (JA4) | `netsec{0fcbf180784976206e1bd7e79a4963c44cf8ce49fe477417}` |
| Lab3 · Crack the office Wi-Fi | `netsec{b9a2af2ef85a8560415f3d5f508239cb}` |
| Lab3 · Key reinstallation (KRACK) | `netsec{88e56fe8c01f3839e3f172fbda1a86da}` |
| Lab4 · GATT log | `netsec{2d6b47e8a1822d8bd2945e3e5addfee3}` |
| Lab4 · Smart lock | `netsec{cr32_1s_n0t_4_m4c_cd13e35e}` |

## Running

The analysis scripts take the capture as an argument, e.g.:

```bash
python lab2-fingerprinting/task1-nat-tcp-fingerprint/nat_fingerprint.py capture.pcap
```

Dependencies by task: `flask`, `hypercorn[h3]` (Lab1); `tshark` (Lab2);
`hashcat`/`hcxtools` (Lab3 Task1); `scapy` (Lab3 Task2, Lab4).

## Not included

Captures (`.pcap`), certificates and private keys (`cert.pem`, `key.pem`,
`ca.crt`), and client authorization keys are course attachments or secrets and
are **not** committed here. Point the scripts at your own copies.
