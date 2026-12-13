"""Lab 1 - Task 4: HTTP/3 (QUIC) server, with a classic HTTPS server beside it.

Hypercorn serves the same Flask app over TCP (HTTP/1.1 and HTTP/2) on 4433/tcp
and over QUIC (HTTP/3, ALPN 'h3') on 4433/udp. The certificate is self-signed
with SAN 'server.netsec.lab'. Remember to open 4433/udp in the firewall.
"""
import asyncio
import hashlib

from flask import Flask, Response, request
from hypercorn.asyncio import serve
from hypercorn.config import Config
from hypercorn.middleware import AsyncioWSGIMiddleware

HOST = "0.0.0.0"
app = Flask(__name__)


@app.get("/")
def home():
    # Alt-Svc advertises the HTTP/3 endpoint to TCP clients.
    resp = Response("ok", status=200)
    resp.headers["Alt-Svc"] = 'h3=":4433"'
    return resp


@app.get("/proto")
def proto():
    # e.g. HTTP/3 over QUIC, HTTP/1.1 or HTTP/2 over TCP.
    return Response(request.environ.get("SERVER_PROTOCOL", ""), mimetype="text/plain")


@app.post("/hash")
def hash_body():
    # SHA-256 of the raw body; the checker sends many of these in parallel
    # on one QUIC connection (concurrent streams), bodies up to 256 KB.
    digest = hashlib.sha256(request.get_data(cache=False)).hexdigest()
    return Response(digest, mimetype="text/plain")


async def main():
    config = Config()
    config.bind = [f"{HOST}:4433"]        # HTTPS over TCP
    config.quic_bind = [f"{HOST}:4433"]   # HTTP/3 over QUIC (UDP)
    config.certfile = "cert.pem"
    config.keyfile = "key.pem"
    await serve(AsyncioWSGIMiddleware(app, max_body_size=1 << 20), config)


if __name__ == "__main__":
    asyncio.run(main())
