"""Lab 1 - Task 1: line-based TCP server (port 9001).

Text protocol: one command per line ('\\n'), one reply per line, same order.
A connection may carry many commands; several clients run at the same time.
"""
import socket
import threading

HOST, PORT = "0.0.0.0", 9001

# Key-value store shared by every connection, so it needs a lock.
store = {}
lock = threading.Lock()


def handle_command(line: str) -> str:
    head, sep, rest = line.partition(" ")  # rest = everything after the first space
    cmd = head.upper()

    if cmd == "PING":
        return "PONG"

    if cmd == "ECHO":
        return rest if sep else "ERR"  # echo the text, spaces included

    if cmd == "SET":
        key, ksep, value = rest.partition(" ")
        if not key or not ksep or not value:  # need a key and a non-empty value
            return "ERR"
        with lock:
            store[key] = value  # a new SET overwrites the old value
        return "OK"

    if cmd == "GET":
        if not rest or " " in rest:  # the key has no spaces
            return "ERR"
        with lock:
            return store.get(rest, "NOT_FOUND")

    return "ERR"  # unknown command


def handle_client(conn: socket.socket):
    # Buffer bytes until a full line arrives: one segment may hold several
    # commands, and one command may be split across several segments.
    buffer = b""
    with conn:
        while True:
            data = conn.recv(4096)
            if not data:
                return
            buffer += data
            while b"\n" in buffer:
                raw, buffer = buffer.split(b"\n", 1)
                line = raw.rstrip(b"\r").decode("utf-8", "replace")
                conn.sendall((handle_command(line) + "\n").encode())


def main():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as server:
        server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        server.bind((HOST, PORT))
        server.listen()
        print(f"TCP server listening on {HOST}:{PORT}")
        while True:
            conn, _ = server.accept()
            # One daemon thread per client -> concurrent clients.
            threading.Thread(target=handle_client, args=(conn,), daemon=True).start()


if __name__ == "__main__":
    main()
