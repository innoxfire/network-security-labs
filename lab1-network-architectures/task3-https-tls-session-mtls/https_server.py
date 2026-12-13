"""Lab 1 - Task 3 (parts 1-2): HTTPS server with a login session cookie (port 8443).

The certificate is self-signed and carries the SAN 'server.netsec.lab'.
Flask's signed session cookie is sent with the Secure and HttpOnly attributes.
"""
import os
import secrets

from flask import Flask, request, jsonify, session

app = Flask(__name__)
app.config.update(
    SECRET_KEY=os.environ.get("FLASK_SECRET_KEY") or secrets.token_hex(32),
    SESSION_COOKIE_SECURE=True,    # cookie only sent over HTTPS
    SESSION_COOKIE_HTTPONLY=True,  # cookie hidden from JavaScript
)


@app.get("/")
def home():
    return "ok", 200


@app.post("/login")
def login():
    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return jsonify({"error": "bad request"}), 400
    user, password = body.get("user"), body.get("password")

    # Only the right password logs in; a wrong one sets no cookie.
    if isinstance(user, str) and user and password == "netsec":
        session.clear()
        session["user"] = user  # stored in the signed session cookie
        return jsonify({"message": "login ok"}), 200
    return jsonify({"error": "invalid credentials"}), 401


@app.get("/me")
def me():
    user = session.get("user")  # read back from a valid cookie
    if not isinstance(user, str):
        return jsonify({"error": "login required"}), 401
    return jsonify({"user": user}), 200


if __name__ == "__main__":
    # cert.pem/key.pem: self-signed, SAN = server.netsec.lab (the SNI the checker uses).
    app.run(host="0.0.0.0", port=8443, ssl_context=("cert.pem", "key.pem"))
