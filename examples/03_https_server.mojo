"""Serves a page over HTTPS, one client at a time.

Run with the test certificate: pixi run mojo -I . examples/03_https_server.mojo
Then connect with: curl --cacert test/data/ca.pem https://localhost:8443
"""
from std.pathlib import Path

from rustle import CertifiedKey, CryptoProvider, ServerConfig, ServerConnection, TcpListener, TcpStream, TlsStream


def respond(config: ServerConfig, var tcp: TcpStream) raises:
    """Answers one request."""
    # A client that stalls would otherwise keep everyone else waiting.
    tcp.set_timeout(milliseconds=5000)
    var stream = TlsStream(ServerConnection(config), tcp^)

    var request = String()
    var buf = List[UInt8](length=4096, fill=0)
    while "\r\n\r\n" not in request:
        var n = stream.read(buf)
        if n == 0 or request.byte_length() > 16_384:
            return
        request += String(from_utf8_lossy=Span(buf)[:n])

    var body = String("Hello over ", stream.conn.protocol_version().value(), "\n")
    stream.write(
        String("HTTP/1.1 200 OK\r\nContent-Length: ", body.byte_length(), "\r\nConnection: close\r\n\r\n", body)
    )
    stream^.close()


def main() raises:
    var provider = CryptoProvider()
    var key = CertifiedKey(
        provider,
        cert_chain_pem=Path("test/data/localhost-cert.pem").read_bytes(),
        private_key_pem=Path("test/data/localhost-key.pem").read_bytes(),
    )
    var config = ServerConfig(key, provider)
    var listener = TcpListener("127.0.0.1", 8443)
    print("Listening on https://localhost:8443")
    while True:
        var tcp = listener.accept()
        try:
            respond(config, tcp^)
        except e:
            # One client's failure must not stop the server.
            print("client failed:", e)
