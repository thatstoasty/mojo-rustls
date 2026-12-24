"""Tests of the server API, against OpenSSL clients on a local socket and against rustle's own client in memory."""
from harness import run_suite
from std.pathlib import Path
from std.python import Python, PythonObject
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from rustle import (
    Acceptor,
    CertifiedKey,
    ClientCertVerifier,
    ClientCertVerifierBuilder,
    ClientConfigBuilder,
    ClientConnection,
    Connection,
    CryptoProvider,
    HandshakeKind,
    IncomingStream,
    IoError,
    RootCertStore,
    RustlsResult,
    ServerCertVerifier,
    ServerConfig,
    ServerConfigBuilder,
    ServerConnection,
    TcpListener,
    TcpStream,
    TlsStream,
    TlsVersion,
    Transport,
)


struct Client(Movable):
    """A running `tls_client.py`."""

    var process: PythonObject

    def __init__(out self, listener: TcpListener, *options: String) raises:
        var command = Python.list("python3", "test/tls_client.py", String(listener.port()))
        for option in options:
            command.append(option)
        var subprocess = Python.import_module("subprocess")
        self.process = subprocess.Popen(command, stdout=subprocess.PIPE, text=True)

    def output(deinit self) raises -> String:
        """Waits for the client to finish and returns what it printed."""
        return String(py=self.process.communicate()[0].strip())


def read_file(path: String) raises -> List[UInt8]:
    return Path(path).read_bytes()


def load_key(provider: CryptoProvider) raises -> CertifiedKey:
    return CertifiedKey(
        provider,
        cert_chain_pem=read_file("test/data/localhost-cert.pem"),
        private_key_pem=read_file("test/data/localhost-key.pem"),
    )


def new_builder(
    provider: CryptoProvider, versions: List[TlsVersion] = [.TLS_1_3, .TLS_1_2]
) raises -> ServerConfigBuilder:
    var builder = ServerConfigBuilder(provider, versions)
    builder.set_certified_keys(load_key(provider))
    return builder^


def new_config() raises -> ServerConfig:
    var provider = CryptoProvider()
    return ServerConfig(load_key(provider), provider)


def read_line[C: Connection, T: Transport](mut stream: TlsStream[C, T]) raises -> String:
    var line = List[UInt8]()
    var buf = List[UInt8](length=4096, fill=0)
    while True:
        var n = stream.read(buf)
        if n == 0:
            raise Error("the stream ended early")
        line.extend(Span(buf)[:n])
        if line[len(line) - 1] == 10:
            _ = line.pop()
            return String(from_utf8=line)


def greet(var stream: TlsStream[ServerConnection, TcpStream]) raises:
    """Replies to one line and closes the connection."""
    var line = read_line(stream)
    stream.write("you said " + line)
    stream^.close()


def serve(mut listener: TcpListener, config: ServerConfig) raises -> TlsStream[ServerConnection, TcpStream]:
    """Accepts one client. The timeout keeps a broken test from hanging."""
    var tcp = listener.accept()
    tcp.set_timeout(milliseconds=10_000)
    return TlsStream(ServerConnection(config), tcp^)


def handshake_error(var stream: TlsStream[ServerConnection, TcpStream]) raises -> RustlsResult:
    """Returns the rustls result code of the handshake, which must fail."""
    try:
        stream.handshake()
    except e:
        guard case .some(code) = e.code() else:
            raise Error("not a rustls error: ", e)
        return code
    raise Error("the handshake should have failed")


# ===----------------------------------------------------------------------=== #
# OpenSSL clients
# ===----------------------------------------------------------------------=== #


def test_protocol_versions() raises:
    var listener = TcpListener("127.0.0.1", 0)
    var config = new_config()
    var client = Client(listener)
    var stream = serve(listener, config)
    stream.handshake()
    assert_equal(stream.conn.protocol_version().value(), TlsVersion.TLS_1_3)
    assert_equal(stream.conn.server_name().value(), "localhost")
    assert_equal(len(stream.conn.peer_certificates()), 0)
    greet(stream^)
    assert_equal(client^.output(), "ok TLSv1.3 None False you said hello")

    client = Client(listener, "--tls12")
    greet(serve(listener, config))
    assert_equal(client^.output(), "ok TLSv1.2 None False you said hello")


def test_version_mismatch() raises:
    var listener = TcpListener("127.0.0.1", 0)
    var config = new_builder(CryptoProvider(), [.TLS_1_3]).build()
    var client = Client(listener, "--tls12")
    assert_equal(handshake_error(serve(listener, config)), RustlsResult.PEER_INCOMPATIBLE_ERROR)
    assert_equal(client^.output(), "error TLSV1_ALERT_PROTOCOL_VERSION")


def test_alpn() raises:
    var listener = TcpListener("127.0.0.1", 0)
    var builder = new_builder(CryptoProvider())
    builder.set_alpn_protocols(["h2", "http/1.1"])
    var config = builder^.build()
    # The server's order decides.
    var client = Client(listener, "--alpn", "http/1.1,h2")
    var stream = serve(listener, config)
    stream.handshake()
    assert_equal(stream.conn.alpn_protocol().value(), "h2")
    greet(stream^)
    assert_equal(client^.output(), "ok TLSv1.3 h2 False you said hello")

    client = Client(listener, "--alpn", "ftp")
    assert_equal(handshake_error(serve(listener, config)), RustlsResult.NO_APPLICATION_PROTOCOL)
    assert_equal(client^.output(), "error TLSV1_ALERT_NO_APPLICATION_PROTOCOL")


def test_resumption() raises:
    var listener = TcpListener("127.0.0.1", 0)
    for tickets in [2, 0]:
        var builder = new_builder(CryptoProvider())
        builder.set_session_tickets(tickets)
        var config = builder^.build()
        var client = Client(listener, "--connections", "2")
        greet(serve(listener, config))
        var stream = serve(listener, config)
        stream.handshake()
        assert_equal(stream.conn.handshake_kind() == HandshakeKind.RESUMED, tickets > 0)
        greet(stream^)
        assert_true(client^.output().endswith(String("TLSv1.3 None ", tickets > 0, " you said hello")))


def test_large_transfer() raises:
    var listener = TcpListener("127.0.0.1", 0)
    var client = Client(listener, "--send", "0123456789", "--repeat", "200000")
    var stream = serve(listener, new_config())
    var line = read_line(stream)
    assert_equal(line.byte_length(), 2_000_000)
    stream.write(line)
    stream^.close()
    assert_equal(client^.output(), "ok TLSv1.3 None False 2000000 bytes")


def test_required_client_certificate() raises:
    var listener = TcpListener("127.0.0.1", 0)
    var provider = CryptoProvider()
    var builder = new_builder(provider)
    builder.set_client_verifier(ClientCertVerifier.with_roots(provider, RootCertStore.from_file("test/data/ca.pem")))
    var config = builder^.build()

    var client = Client(listener, "--cert")
    var stream = serve(listener, config)
    stream.handshake()
    assert_true(len(stream.conn.peer_certificates()[0]) > 100)
    greet(stream^)
    assert_equal(client^.output(), "ok TLSv1.3 None False you said hello")

    # With TLS 1.2 the client always gets to read the alert.
    client = Client(listener, "--tls12")
    assert_equal(handshake_error(serve(listener, config)), RustlsResult.NO_CERTIFICATES_PRESENTED)
    assert_true(client^.output().startswith("error"))


def test_optional_client_certificate() raises:
    var listener = TcpListener("127.0.0.1", 0)
    var provider = CryptoProvider()
    var roots = RootCertStore.from_file("test/data/ca.pem")
    for revoked in [False, True]:
        var verifier_builder = ClientCertVerifierBuilder(provider, roots)
        verifier_builder.allow_unauthenticated()
        if revoked:
            verifier_builder.add_crl(read_file("test/data/localhost-revoked.crl.pem"))
            verifier_builder.only_check_end_entity_revocation()
            verifier_builder.allow_unknown_revocation_status()
        var builder = new_builder(provider)
        builder.set_client_verifier(verifier_builder^.build())
        var config = builder^.build()

        # No certificate is fine either way.
        var client = Client(listener)
        greet(serve(listener, config))
        assert_true(client^.output().startswith("ok"))

        # One that is presented must be valid.
        client = Client(listener, "--cert", "--tls12")
        var stream = serve(listener, config)
        if revoked:
            assert_equal(handshake_error(stream^), RustlsResult.CERT_REVOKED)
            assert_true(client^.output().startswith("error"))
        else:
            greet(stream^)
            assert_true(client^.output().startswith("ok"))


def test_choosing_a_config_by_name() raises:
    var listener = TcpListener("127.0.0.1", 0)
    var provider = CryptoProvider()
    var builder = new_builder(provider)
    builder.set_alpn_protocols(["h2"])
    var for_localhost = builder^.build()
    var for_others = new_config()
    for name in ["localhost", "other.example"]:
        var client = Client(listener, "--name", name, "--alpn", "h2,http/1.1")
        var incoming = IncomingStream(listener.accept())
        var hello = incoming.hello()
        assert_equal(hello.server_name.value(), name)
        assert_equal(len(hello.alpn_protocols), 2)
        assert_equal(hello.alpn_protocols[1], "http/1.1")
        assert_true(len(hello.signature_schemes) > 0)
        assert_true(0x1301 in hello.cipher_suites)
        if name == "localhost":
            greet(incoming^.accept(for_localhost))
            assert_equal(client^.output(), "ok TLSv1.3 h2 False you said hello")
        else:
            greet(incoming^.accept(for_others))
            assert_equal(client^.output(), "ok TLSv1.3 None False you said hello")


def test_incoming_stream_errors() raises:
    var listener = TcpListener("127.0.0.1", 0)
    # Not TLS at all. The client is still told so.
    var client = Client(listener, "--plain")
    var incoming = IncomingStream(listener.accept())
    try:
        _ = incoming.hello()
        raise Error("plain HTTP should have been rejected")
    except e:
        assert_true("RUSTLS_RESULT_" in String(e), String(e))
    assert_equal(client^.output(), "alert")

    # A client that the chosen config cannot serve.
    var config = new_builder(CryptoProvider(), [.TLS_1_3]).build()
    client = Client(listener, "--tls12")
    incoming = IncomingStream(listener.accept())
    try:
        _ = incoming^.accept(config)
        raise Error("the client should have been rejected")
    except e:
        assert_true("RUSTLS_RESULT_PEER_INCOMPATIBLE_ERROR" in String(e), String(e))
    assert_equal(client^.output(), "error TLSV1_ALERT_PROTOCOL_VERSION")


def test_client_that_hangs_up() raises:
    var listener = TcpListener("127.0.0.1", 0)
    var config = new_config()
    for _ in range(3):
        _ = TcpStream("127.0.0.1", listener.port())
    # A real client queued behind them is still served.
    var client = Client(listener)
    while True:
        var stream = serve(listener, config)
        try:
            stream.handshake()
        except:
            continue
        greet(stream^)
        break
    assert_true(client^.output().startswith("ok"))


# ===----------------------------------------------------------------------=== #
# In memory
# ===----------------------------------------------------------------------=== #


struct Pipe(Transport):
    """Holds the bytes on their way in one direction, and hands them out a few at a time."""

    var data: List[UInt8]
    var chunk: Int

    def __init__(out self, chunk: Int):
        self.data = []
        self.chunk = chunk

    def read(mut self, buf: MutSpan[UInt8, _]) raises IoError -> Int:
        var n = min(len(buf), len(self.data), self.chunk)
        for i in range(n):
            buf[i] = self.data[i]
        var rest = List[UInt8](Span(self.data)[n:])
        self.data = rest^
        return n

    def write(mut self, data: ImmSpan[UInt8, _]) raises IoError -> Int:
        self.data.extend(data)
        return len(data)


def pump[A: Connection, B: Connection](mut sender: A, mut receiver: B, chunk: Int) raises:
    """Moves all pending TLS data from one side to the other."""
    var pipe = Pipe(chunk)
    while sender.wants_write():
        _ = sender.write_tls(pipe)
    while pipe.data:
        _ = receiver.read_tls(pipe)
        receiver.process_new_packets()


def new_client() raises -> ClientConnection:
    var provider = CryptoProvider()
    var builder = ClientConfigBuilder(provider)
    builder.set_server_verifier(ServerCertVerifier.with_roots(provider, RootCertStore.from_file("test/data/ca.pem")))
    return ClientConnection(builder^.build(), "localhost")


def check_conversation(mut client: ClientConnection, mut server: ServerConnection, chunk: Int) raises:
    for _ in range(5):
        pump(server, client, chunk)
        pump(client, server, chunk)
    assert_false(client.is_handshaking())
    assert_false(server.is_handshaking())
    assert_equal(client.cipher_suite().value(), server.cipher_suite().value())

    var buf = List[UInt8](length=64, fill=0)
    assert_equal(server.write("ping".as_bytes()), 4)
    pump(server, client, chunk)
    assert_equal(client.read(buf).value(), 4)
    assert_equal(client.write("pong!".as_bytes()), 5)
    client.send_close_notify()
    pump(client, server, chunk)
    assert_equal(server.read(buf).value(), 5)
    assert_equal(String(from_utf8=Span(buf)[:5]), "pong!")
    assert_equal(server.read(buf).value(), 0)


def test_rustle_on_both_sides() raises:
    for chunk in [1, 100, 100_000]:
        var client = new_client()
        var server = ServerConnection(new_config())
        assert_false(server.server_name())
        pump(client, server, chunk)
        assert_equal(server.server_name().value(), "localhost")
        check_conversation(client, server, chunk)


def test_acceptor() raises:
    var config = new_config()
    for chunk in [1, 100_000]:
        var client = new_client()
        var pipe = Pipe(chunk)
        while client.wants_write():
            _ = client.write_tls(pipe)

        var acceptor = Acceptor()
        assert_false(acceptor.accept())
        try:
            _ = acceptor.into_connection(config)
            raise Error("there is nothing to accept yet")
        except e:
            assert_true("RUSTLS_RESULT_ACCEPTOR_NOT_READY" in String(e), String(e))
        while not acceptor.accept():
            assert_true(acceptor.read_tls(pipe) > 0)
        # It can be read again.
        assert_equal(acceptor.accept().value().server_name.value(), "localhost")
        var server = acceptor.into_connection(config)
        # There is no error to report, so nothing is written.
        acceptor.write_alert(pipe)
        assert_equal(len(pipe.data), 0)
        check_conversation(client, server, chunk)


# ===----------------------------------------------------------------------=== #
# Invalid input
# ===----------------------------------------------------------------------=== #


def test_configuration_errors() raises:
    var provider = CryptoProvider()
    try:
        _ = ServerConfigBuilder(provider).build()
        raise Error("building without a certificate should have failed")
    except e:
        assert_true("RUSTLS_RESULT_" in String(e), String(e))

    var builder = ServerConfigBuilder(provider)
    try:
        builder.set_certified_keys()
        raise Error("setting no keys should have failed")
    except e:
        assert_true("RUSTLS_RESULT_INVALID_PARAMETER" in String(e), String(e))
    try:
        builder.set_session_tickets(-1)
        raise Error("a negative count should have failed")
    except e:
        assert_true("RUSTLS_RESULT_INVALID_PARAMETER" in String(e), String(e))
    try:
        builder.set_alpn_protocols([""])
        raise Error("an empty protocol name should have failed")
    except e:
        assert_true("RUSTLS_RESULT_INVALID_PARAMETER" in String(e), String(e))
    builder.set_ignore_client_order(True)


def test_port_in_use() raises:
    var listener = TcpListener("127.0.0.1", 0)
    try:
        _ = TcpListener("127.0.0.1", listener.port())
    except e:
        assert_true("(errno " in String(e), String(e))
        assert_true(listener.port() > 0)
        return
    raise Error("listening on a used port should have failed")


def main() raises:
    run_suite(TestSuite.discover_tests[__functions_in_module()]())
