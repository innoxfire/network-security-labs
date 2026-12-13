# Lab 3 — Task 1: Crack the office Wi-Fi (WPA2-PSK)

This task is solved with standard tools, no custom code. Steps and the recovered
passphrase are documented in the [lab README](../README.md#task-1--crack-the-office-wi-fi-wpa2-psk).

```bash
# 1. convert the capture to the hashcat 22000 format
hcxpcapngtool -o handshake.hc22000 capture.pcap

# 2. brute-force "Acme" + six digits (mask attack)
hashcat -m 22000 -a 3 handshake.hc22000 'Acme?d?d?d?d?d?d'
```

Passphrase: `Acme757150` (SSID `Acme-WiFi`; `Acme445456` is a decoy network with
the same SSID). Set it in Wireshark as a `wpa-pwd` decryption key to read the
employee's `POST /api/notes`.

Flag: `netsec{b9a2af2ef85a8560415f3d5f508239cb}`
