"""Connects to a server whose certificate comes from a private certificate authority.

Run with: pixi run mojo -I . examples/02_custom_roots.mojo CA_FILE HOST PORT
"""
from std.sys import argv

from rustle import (
    ClientConfigBuilder,
    ClientConnection,
    CryptoProvider,
    RootCertStore,
    ServerCertVerifier,
    TcpStream,
    TlsStream,
)


def main() raises:
    var args = argv()
    if len(args) != 4:
        print("usage: 02_custom_roots.mojo CA_FILE HOST PORT")
        return
    var host = String(args[2])

    var provider = CryptoProvider()
    var roots = RootCertStore.from_file(String(args[1]))
    var builder = ClientConfigBuilder(provider)
    builder.set_server_verifier(ServerCertVerifier.with_roots(provider, roots))
    builder.set_alpn_protocols(["http/1.1"])
    var config = builder^.build()

    # Creating the socket separately allows a timeout for the handshake, reads and writes.
    var tcp = TcpStream(host, UInt16(Int(args[3])))
    tcp.set_timeout(milliseconds=5000)
    var stream = TlsStream(ClientConnection(config, host), tcp^)
    stream.handshake()

    print("Protocol:", stream.conn.protocol_version().value())
    print("Key exchange:", stream.conn.key_exchange_group().value())
    print("Certificates received:", len(stream.conn.peer_certificates()))
    stream^.close()
