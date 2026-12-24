"""A TLS server for `test_client.mojo`, built on OpenSSL so that rustle is tested against another implementation.

Listens on a free port of 127.0.0.1, prints the port, and runs until its stdin closes. Each connection sends one line:
    echo TEXT    reply with TEXT and close cleanly
    info         reply with `ALPN protocol,client certificate's common name,whether the session was resumed`
    size         read a number, then that many bytes, and reply with the same bytes
    truncate     reply with `partial` and drop the connection without closing the TLS session
    silent       never reply
"""

import socket
import ssl
import sys
import threading

DATA = "test/data/"


def handle(raw: socket.socket, context: ssl.SSLContext) -> None:
    try:
        with context.wrap_socket(raw, server_side=True) as conn:
            stream = conn.makefile("rwb")
            command, _, argument = stream.readline().decode().rstrip("\n").partition(" ")
            if command == "echo":
                conn.sendall(argument.encode())
            elif command == "info":
                subject = dict(entry[0] for entry in (conn.getpeercert() or {}).get("subject", ()))
                reply = f"{conn.selected_alpn_protocol()},{subject.get('commonName')},{conn.session_reused}"
                conn.sendall(reply.encode())
            elif command == "size":
                conn.sendall(stream.read(int(argument)))
            elif command == "truncate":
                conn.sendall(b"partial")
                conn.shutdown(socket.SHUT_RDWR)
                return
            elif command == "silent":
                conn.recv(1)
                return
            conn.unwrap()
    except OSError:
        # Tests reject the server's certificate and hang up early on purpose.
        pass


def main() -> None:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(DATA + "localhost-cert.pem", DATA + "localhost-key.pem")
    context.load_verify_locations(DATA + "ca.pem")
    context.verify_mode = ssl.CERT_OPTIONAL
    context.set_alpn_protocols(["h2", "http/1.1"])

    listener = socket.create_server(("127.0.0.1", 0))
    print(listener.getsockname()[1], flush=True)

    def serve() -> None:
        while True:
            raw, _ = listener.accept()
            threading.Thread(target=handle, args=(raw, context), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    sys.stdin.read()


if __name__ == "__main__":
    main()
