# Lab 1 — Network Architectures

Five small servers, one per task. Replace the bind address with your VPN IP and
provide `cert.pem`/`key.pem` (self-signed, SAN `server.netsec.lab`) where needed.

| Task | Folder | Port | Flag |
|------|--------|------|------|
| TCP line server | [task1-tcp-line-server](task1-tcp-line-server) | 9001/tcp | `netsec{0n3_l1n3_4t_4_t1m3_07bb699d}` |
| HTTP mini API | [task2-http-mini-api](task2-http-mini-api) | 8080/tcp | `netsec{1m_4_t34p0t_418_93c175a2}` |
| HTTPS / session / mTLS | [task3-https-tls-session-mtls](task3-https-tls-session-mtls) | 8443, 8444 | `netsec{mTLS_wh0_4r3_y0u_9eaea313}` |
| HTTP/3 (QUIC) | [task4-http3-quic](task4-http3-quic) | 4433/tcp+udp | `netsec{UDP_bu7_w1th_f33l1ng5_0ea07dbb}` |
| Onion hidden service | [task5-onion-hidden-service](task5-onion-hidden-service) | 8090/tcp | `netsec{h1dd3n_bu7_n0t_f0rg0tt3n_07afbc43}` |

## Notes per task

- **Task 1** — one thread per client; bytes are buffered until a full `\n` line
  is available, so commands that span or share TCP segments are handled. The
  key-value store is global and lock-protected, so values are shared across
  connections.
- **Task 2** — Flask. The `<int:id>` converter yields 404 on a non-numeric id,
  and Flask returns 405 for methods the route does not allow (e.g. PUT).
- **Task 3** — `https_server.py` sets a signed session cookie with `Secure` and
  `HttpOnly`; `mtls_server.py` trusts only `ca.crt` and returns the client
  certificate's CN on `/whoami`.
- **Task 4** — Hypercorn serves the same app over TCP and QUIC on 4433;
  `Alt-Svc: h3=":4433"` advertises HTTP/3. Open 4433/udp in the firewall.
- **Task 5** — Tor publishes the Flask app as a v3 onion service; drop the
  course key `netsec.auth` into `authorized_clients/` to enable client auth.

```bash
python task1-tcp-line-server/server.py
python task2-http-mini-api/app.py
python task3-https-tls-session-mtls/https_server.py
python task3-https-tls-session-mtls/mtls_server.py
python task4-http3-quic/server.py          # needs hypercorn[h3]
python task5-onion-hidden-service/onion_service.py   # needs tor + stem
```
