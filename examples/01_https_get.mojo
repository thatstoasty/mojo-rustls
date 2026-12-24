"""Fetches a page over HTTPS. The operating system decides which certificates to trust.

Run with: pixi run mojo -I . examples/01_https_get.mojo [host]
"""
from std.sys import argv

from rustle import ClientConfig, connect


def main() raises:
    var args = argv()
    var host = String(args[1]) if len(args) > 1 else "example.com"

    var stream = connect(ClientConfig(), host)
    print("Connected with", stream.conn.protocol_version().value(), "using", stream.conn.cipher_suite().value())

    stream.write(String("GET / HTTP/1.1\r\nHost: ", host, "\r\nConnection: close\r\n\r\n"))
    var response = String(from_utf8_lossy=stream.read_to_end())
    stream^.close()
    print(response)
