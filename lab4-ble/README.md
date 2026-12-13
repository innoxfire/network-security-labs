# Lab 4 — Bluetooth Low Energy

Both tasks read a BLE link-layer capture with `scapy`. Nothing is paired, so
everything is in the clear. Multi-byte values are little-endian, UUIDs included.

## Task 1 — GATT log

A phone downloads the history of two sensors on the *Log Data* characteristic
(UUID `6e400001-b5a3-f393-e0a9-e50e24dc4179`). For each connection the script
finds that characteristic's value handle from the Read-By-Type responses, then
collects its Handle-Value-Notifications (`seq (2 B LE) | text`), drops
duplicates, sorts by `seq` and joins the pieces. The flag is in the
`ENV-MeetingRoom` log.

```bash
python task1-gatt-log/gatt_log.py capture.pcap
```

Flag: `netsec{2d6b47e8a1822d8bd2945e3e5addfee3}`

## Task 2 — Smart lock

The lock has no pairing; it "secures" commands with a fixed 11-byte XOR
keystream, not a MAC. Frame layout:
`op(1) | counter(2 LE) | challenge(4) | crc32(op|counter|challenge)(4 LE)`, all
XOR-ed with the key. The status frames are known plaintext (`op = 0x00`, the
counter is the last read value + 1, the challenge is the one just sent), so
`recover_key.py` recovers the keystream `cbdde7f43002919ae455a5`.

With the keystream we forge a valid *open* command for any challenge, using a
counter above every one seen (so the replay guard is useless). `smart_lock_client.py`
plays the app on 9101/tcp and answers each `NOTIFY` with a `WRITE`.

```bash
python task2-smart-lock/recover_key.py capture.pcap   # derive the keystream
python task2-smart-lock/smart_lock_client.py          # open the door (live checker)
```

Flag: `netsec{cr32_1s_n0t_4_m4c_cd13e35e}`
