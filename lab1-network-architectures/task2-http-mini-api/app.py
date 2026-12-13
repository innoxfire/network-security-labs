"""Lab 1 - Task 2: mini HTTP API (port 8080) with Flask.

Routes: GET / , GET /echo?msg= , and a small REST resource /notes.
"""
from flask import Flask, request, jsonify

app = Flask(__name__)

notes = {}      # id -> text
next_id = 0


@app.get("/")
def home():
    return "ok", 200


@app.get("/echo")
def echo():
    # Flask already URL-decodes query parameters.
    return jsonify({"msg": request.args.get("msg", "")}), 200


# POST /notes creates a note; GET/DELETE /notes/<id> read or remove it.
# A non-numeric id never matches <int:...>, so Flask returns 404 on its own.
@app.route("/notes", methods=["POST"])
@app.route("/notes/<int:note_id>", methods=["GET", "DELETE"])
def notes_handler(note_id=None):
    global next_id

    if request.method == "POST":
        if request.content_type != "application/json":
            return jsonify({"error": "content-type must be application/json"}), 415
        body = request.get_json(silent=True)  # None if the JSON is malformed
        if not isinstance(body, dict) or not isinstance(body.get("text"), str):
            return jsonify({"error": "missing or non-string 'text'"}), 400
        next_id += 1
        notes[next_id] = body["text"]
        return jsonify({"id": next_id}), 201

    if note_id not in notes:
        return jsonify({"error": "not found"}), 404

    if request.method == "GET":
        return jsonify({"id": note_id, "text": notes[note_id]}), 200

    del notes[note_id]          # DELETE
    return "", 204


if __name__ == "__main__":
    # Flask answers 405 by itself for a method the route does not allow (e.g. PUT).
    app.run(host="0.0.0.0", port=8080)
