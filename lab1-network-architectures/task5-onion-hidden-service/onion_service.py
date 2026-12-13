"""Lab 1 - Task 5: publish a v3 onion service for the app and keep its address.

Tor is started with a HiddenServiceDir; its 'hostname' file holds the .onion
address. v3 client authorization is enabled by dropping the course public key
(netsec.auth) into <HiddenServiceDir>/authorized_clients, so only authorized
clients can reach the service.
"""
import time
from pathlib import Path
from threading import Thread

from stem.process import launch_tor_with_config
from werkzeug.serving import make_server

import app as webapp

VPN_IP = "0.0.0.0"          # set to your VPN address
HTTP_PORT = 8090

BASE = Path.home() / ".netsec-onion"
SERVICE_DIR = BASE / "hidden_service"
AUTH_DIR = SERVICE_DIR / "authorized_clients"


def main():
    for d in (BASE, SERVICE_DIR, AUTH_DIR):
        d.mkdir(mode=0o700, parents=True, exist_ok=True)
    # Put the course key here: AUTH_DIR / "course.auth" = contents of netsec.auth

    # Start the Flask app in a thread (shares state with the onion site).
    http = make_server(VPN_IP, HTTP_PORT, webapp.app)
    Thread(target=http.serve_forever, daemon=True).start()

    tor = launch_tor_with_config(
        config={
            "DataDirectory": str(BASE / "tor-data"),
            "SocksPort": "0",
            "HiddenServiceDir": str(SERVICE_DIR),
            "HiddenServicePort": f"80 {VPN_IP}:{HTTP_PORT}",
            "HiddenServiceVersion": "3",
        },
        take_ownership=True,
    )
    try:
        # Publishing can take 1-2 minutes.
        print("onion address:", (SERVICE_DIR / "hostname").read_text().strip())
        while tor.poll() is None:
            time.sleep(1)
    finally:
        http.shutdown()
        tor.terminate()


if __name__ == "__main__":
    main()
