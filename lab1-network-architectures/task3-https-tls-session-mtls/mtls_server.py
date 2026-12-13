"""Lab 1 - Task 3 (part 3): mutual-TLS server (port 8444).

Same server certificate, but every client must present a certificate signed by
the course CA (ca.crt). /whoami returns the client certificate's Common Name.
"""
import ssl

from flask import Flask, request, Response
from werkzeug.serving import WSGIRequestHandler


class MTLSRequestHandler(WSGIRequestHandler):
    # Copy the verified client certificate into the WSGI environment.
    def make_environ(self):
        environ = super().make_environ()
        environ["CLIENT_CERT"] = self.connection.getpeercert()
        return environ


app = Flask(__name__)


@app.get("/whoami")
def whoami():
    cert = request.environ.get("CLIENT_CERT")
    if not cert:
        return Response("no client certificate", status=403)
    # subject is a tuple of RDNs; find the commonName entry.
    for rdn in cert.get("subject", []):
        for key, value in rdn:
            if key == "commonName":
                return Response(value, mimetype="text/plain")
    return Response("no CN", status=400)


if __name__ == "__main__":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("cert.pem", "key.pem")
    ctx.load_verify_locations("ca.crt")      # trust only the course CA
    ctx.verify_mode = ssl.CERT_REQUIRED      # reject clients without a valid cert
    app.run(host="0.0.0.0", port=8444, ssl_context=ctx,
            request_handler=MTLSRequestHandler)
