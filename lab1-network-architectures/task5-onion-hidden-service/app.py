"""Lab 1 - Task 5: the web app behind the v3 onion service (port 8090).

The onion site and port 8090 share the same process, so they share the token:
POST /claim stores the last token, GET /claim returns it as plain text.
"""
from flask import Flask, request

app = Flask(__name__)
last_token = ""


@app.get("/")
def home():
    return "ok", 200


@app.post("/claim")
def set_claim():
    global last_token
    last_token = request.get_data(as_text=True)  # proof-of-ownership token
    return "", 200


@app.get("/claim")
def get_claim():
    return last_token, 200, {"Content-Type": "text/plain"}


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8090)
