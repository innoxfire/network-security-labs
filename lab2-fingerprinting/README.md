# Lab 2 — Fingerprinting

Both tasks tell hosts/applications apart by *how* they communicate, not by their
(shared) IP. Each script takes the capture as an argument and prints the flag.

## Task 1 — Who is behind the NAT?

All office PCs share `198.51.100.7` behind a NAT. The PC that did
`POST /admin/login` is isolated by its TCP stack, with two independent
fingerprints that agree:

- **SYN signature** — initial TTL, window, MSS, window scale and TCP option
  order. The admin's is `TTL 63, win 65535, MSS 1400, WScale 10, opts 2,1,3,4,8`.
- **TCP timestamp clock** — `TSval = hz·t + offset`. Every connection of one
  host lies on the same line (here `hz ≈ 250`); the boot-time offset separates
  hosts that happen to share a SYN signature.

The admin's 21 connections carry the `X-Trace: <n>-<hex>` pieces; sorted by
`n = 1..8` they form the token.

```bash
python task1-nat-tcp-fingerprint/nat_fingerprint.py capture.pcap
```

Flag: `netsec{e90ec1f216e42a85386d260eef9ddbfb6b55eb5efac2fde3}`

## Task 2 — Which app calls home? (JA4)

30 minutes of HTTPS; one connection reaches the C2 `syncbridge.example`. JA4
hashes the ClientHello (TLS version, sorted cipher suites and extensions,
signature algorithms; GREASE ignored). The malware shares its first two JA4
parts with real browsers, but its extension hash (part `c`) is unique, so the
full JA4 `t13d1516h2_8daaf6152771_9829734ff3cf` pins exactly its 8 connections.
The first SNI label of each, in capture order, forms the token.

```bash
python task2-ja4-tls/ja4_malware.py capture.pcap
```

Flag: `netsec{0fcbf180784976206e1bd7e79a4963c44cf8ce49fe477417}`
