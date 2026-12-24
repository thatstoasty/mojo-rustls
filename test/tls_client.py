"""A TLS client for `test_server.mojo`, built on OpenSSL so that rustle is tested against another implementation.

Connects to 127.0.0.1, sends `--send` and a newline, reads until the server closes, and prints one line per connection:
    ok VERSION ALPN RESUMED REPLY
    error REASON
"""

import argparse
import socket
import ssl

DATA = "test/data/"


def run(args: argparse.Namespace, context: ssl.SSLContext, session: ssl.SSLSession | None) -> ssl.SSLSession | None:
    try:
        with socket.create_connection(("127.0.0.1", args.port), timeout=10) as raw:
            if args.plain:
                raw.sendall(b"GET / HTTP/1.1\r\n\r\n")
                print("alert" if raw.recv(1) == b"\x15" else "no alert")
                return None
            with context.wrap_socket(raw, server_hostname=args.name, session=session) as conn:
                conn.sendall(args.send.encode() * args.repeat + b"\n")
                reply = b""
                while chunk := conn.recv(65536):
                    reply += chunk
                text = reply.decode() if len(reply) < 1000 else f"{len(reply)} bytes"
                print("ok", conn.version(), conn.selected_alpn_protocol(), conn.session_reused, text)
                return conn.session
    except ssl.SSLError as e:
        print("error", e.reason)
    except OSError as e:
        print("error", type(e).__name__)
    return None


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("port", type=int)
    parser.add_argument("--name", default="localhost")
    parser.add_argument("--alpn")
    parser.add_argument("--cert", action="store_true", help="present a client certificate")
    parser.add_argument("--tls12", action="store_true", help="speak nothing newer than TLS 1.2")
    parser.add_argument("--plain", action="store_true", help="send plain HTTP instead of TLS")
    parser.add_argument("--send", default="hello")
    parser.add_argument("--repeat", type=int, default=1)
    parser.add_argument("--connections", type=int, default=1, help="later ones resume the first one's session")
    args = parser.parse_args()

    context = ssl.create_default_context(cafile=DATA + "ca.pem")
    # The test certificates predate the extensions that this flag, on by default since Python 3.13, insists on.
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    context.check_hostname = args.name == "localhost"
    if args.alpn:
        context.set_alpn_protocols(args.alpn.split(","))
    if args.cert:
        context.load_cert_chain(DATA + "localhost-cert.pem", DATA + "localhost-key.pem")
    if args.tls12:
        context.maximum_version = ssl.TLSVersion.TLSv1_2

    session = None
    for _ in range(args.connections):
        session = run(args, context, session)


if __name__ == "__main__":
    main()
