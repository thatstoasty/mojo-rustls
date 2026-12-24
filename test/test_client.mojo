"""Tests of the client API against an OpenSSL server on a local socket. See `tls_server.py`."""
from harness import run_suite
from std.ffi import ErrNo
from std.pathlib import Path
from std.python import Python, PythonObject
from std.testing import TestSuite, assert_equal, assert_false, assert_true

from rustle import (
    CertifiedKey,
    ClientConfig,
    ClientConfigBuilder,
    ClientConnection,
    CryptoProvider,
    HandshakeKind,
    IoError,
    PresentedCertificate,
    RootCertStore,
    RootCertStoreBuilder,
    RustleError,
    RustlsResult,
    ServerCertVerifier,
    ServerCertVerifierBuilder,
    TcpStream,
    TlsStream,
    TlsVersion,
    Transport,
    connect,
    version,
)


struct Server(Movable):
    """A running `tls_server.py`. It exits when its stdin closes, so it cannot outlive the test."""

    var process: PythonObject
    var port: UInt16

    def __init__(out self) raises:
        var subprocess = Python.import_module("subprocess")
        self.process = subprocess.Popen(
            Python.list("python3", "test/tls_server.py"), stdin=subprocess.PIPE, stdout=subprocess.PIPE
        )
        self.port = UInt16(Int(py=self.process.stdout.readline()))

    def stop(deinit self) raises:
        self.process.stdin.close()
        _ = self.process.wait()
        self.process.stdout.close()


def read_file(path: String) raises -> List[UInt8]:
    return Path(path).read_bytes()


def new_builder(
    provider: CryptoProvider, versions: List[TlsVersion] = [.TLS_1_3, .TLS_1_2]
) raises -> ClientConfigBuilder:
    """Returns a config builder that trusts the test CA."""
    var builder = ClientConfigBuilder(provider, versions)
    builder.set_server_verifier(ServerCertVerifier.with_roots(provider, RootCertStore.from_file("test/data/ca.pem")))
    return builder^


def new_config() raises -> ClientConfig:
    return new_builder(CryptoProvider()).build()


def request[T: Transport](mut stream: TlsStream[ClientConnection, T], command: String) raises -> String:
    stream.write(command + "\n")
    return String(from_utf8=stream.read_to_end())


def connect_error(config: ClientConfig, host: String, port: UInt16) raises -> RustleError:
    """Returns the error from connecting, which must fail."""
    try:
        _ = connect(config, host, port)
    except e:
        return e^
    raise Error("connecting to ", host, " should have failed")


def error_code(error: RustleError) raises -> RustlsResult:
    """Returns the rustls result code of an error, which must have one."""
    guard case .some(code) = error.code() else:
        raise Error("not a rustls error: ", error)
    return code


# ===----------------------------------------------------------------------=== #
# Connecting
# ===----------------------------------------------------------------------=== #


def test_connection_details() raises:
    var server = Server()
    var provider = CryptoProvider()
    for v in [TlsVersion.TLS_1_2, TlsVersion.TLS_1_3]:
        var builder = new_builder(provider, [v])
        builder.set_alpn_protocols(["http/1.1"])
        var stream = connect(builder^.build(), "localhost", server.port)
        assert_false(stream.conn.is_handshaking())
        assert_equal(stream.conn.protocol_version().value(), v)
        assert_equal(stream.conn.alpn_protocol().value(), "http/1.1")
        assert_equal(stream.conn.handshake_kind(), HandshakeKind.FULL)
        assert_true(stream.conn.cipher_suite().value().startswith("TLS"))
        assert_true(stream.conn.key_exchange_group().value().byte_length() > 0)
        assert_true(len(stream.conn.peer_certificates()[0]) > 100)
        assert_equal(request(stream, "info"), "http/1.1,None,False")
        stream^.close()
    server^.stop()


def test_details_before_handshake() raises:
    var conn = ClientConnection(new_config(), "localhost")
    assert_true(conn.is_handshaking())
    assert_true(conn.wants_write())
    assert_false(conn.protocol_version())
    assert_false(conn.alpn_protocol())
    assert_false(conn.cipher_suite())
    assert_false(conn.key_exchange_group())
    assert_equal(len(conn.peer_certificates()), 0)
    var buf = List[UInt8](length=8, fill=0)
    assert_false(conn.read(buf))


def test_session_is_resumed() raises:
    var server = Server()
    var config = new_config()
    var first = connect(config, "localhost", server.port)
    assert_equal(request(first, "info"), "None,None,False")
    var second = connect(config, "localhost", server.port)
    assert_equal(second.conn.handshake_kind(), HandshakeKind.RESUMED)
    assert_equal(request(second, "info"), "None,None,True")
    server^.stop()


def test_large_transfer() raises:
    var server = Server()
    # More than one TLS record and more than the socket's buffers hold.
    var data = List[UInt8](length=3_000_000, fill=0)
    for i in range(len(data)):
        data[i] = UInt8(i * 31 % 251)
    var stream = connect(new_config(), "localhost", server.port)
    stream.conn.set_buffer_limit(20_000)
    stream.write(String("size ", len(data), "\n"))
    stream.write(data)
    assert_true(stream.read_to_end() == data)
    server^.stop()


# ===----------------------------------------------------------------------=== #
# Verifying the server
# ===----------------------------------------------------------------------=== #


def test_untrusted_issuer_is_rejected() raises:
    var server = Server()
    var provider = CryptoProvider()
    # The platform does not trust the test CA.
    var error = connect_error(ClientConfig(), "localhost", server.port)
    assert_true(error_code(error).is_certificate_error(), String(error))

    # Neither does a store with an unrelated root.
    var builder = ClientConfigBuilder(provider)
    var roots = RootCertStore.from_file("test/data/localhost-cert.pem")
    builder.set_server_verifier(ServerCertVerifier.with_roots(provider, roots))
    error = connect_error(builder^.build(), "localhost", server.port)
    assert_true(error_code(error).is_certificate_error(), String(error))
    server^.stop()


def test_wrong_name_is_rejected() raises:
    var server = Server()
    # The certificate is only for `localhost`.
    var error = connect_error(new_config(), "127.0.0.1", server.port)
    assert_equal(error_code(error), RustlsResult.CERT_NOT_VALID_FOR_NAME)
    server^.stop()


def test_nothing_is_sent_to_a_rejected_server() raises:
    var server = Server()
    var stream = TlsStream(ClientConnection(new_config(), "example.com"), TcpStream("localhost", server.port))
    for _ in range(2):
        try:
            stream.write("secret")
        except e:
            assert_equal(error_code(e), RustlsResult.CERT_NOT_VALID_FOR_NAME)
            continue
        raise Error("writing should have failed")
    assert_true(stream.conn.is_handshaking())
    server^.stop()


def test_revoked_certificate_is_rejected() raises:
    var server = Server()
    var provider = CryptoProvider()
    var verifier_builder = ServerCertVerifierBuilder(provider, RootCertStore.from_file("test/data/ca.pem"))
    verifier_builder.add_crl(read_file("test/data/localhost-revoked.crl.pem"))
    verifier_builder.only_check_end_entity_revocation()
    verifier_builder.allow_unknown_revocation_status()
    verifier_builder.enforce_revocation_expiry()
    var builder = ClientConfigBuilder(provider)
    builder.set_server_verifier(verifier_builder^.build())
    var error = connect_error(builder^.build(), "localhost", server.port)
    assert_equal(error_code(error), RustlsResult.CERT_REVOKED)
    server^.stop()


def accept_localhost(cert: PresentedCertificate) -> RustlsResult:
    # OpenSSL also sends the root certificate.
    if cert.server_name == "localhost" and len(cert.end_entity) > 100 and len(cert.intermediates) == 1:
        return .OK
    return .CERT_UNKNOWN_ISSUER


def reject_as_expired(cert: PresentedCertificate) -> RustlsResult:
    return .CERT_EXPIRED


def test_verify_function() raises:
    var server = Server()
    var provider = CryptoProvider()
    var accepting = ClientConfigBuilder(provider)
    accepting.dangerous_set_verify_fn[accept_localhost]()
    var stream = connect(accepting^.build(), "localhost", server.port)
    assert_equal(request(stream, "echo hi"), "hi")

    var rejecting = ClientConfigBuilder(provider)
    rejecting.dangerous_set_verify_fn[reject_as_expired]()
    var error = connect_error(rejecting^.build(), "localhost", server.port)
    assert_equal(error_code(error), RustlsResult.CERT_EXPIRED)
    server^.stop()


def test_client_certificate() raises:
    var server = Server()
    var provider = CryptoProvider()
    var key = CertifiedKey(
        provider,
        cert_chain_pem=read_file("test/data/localhost-cert.pem"),
        private_key_pem=read_file("test/data/localhost-key.pem"),
    )
    key.check_keys_match()
    var builder = new_builder(provider)
    builder.set_certified_key(key)
    var stream = connect(builder^.build(), "localhost", server.port)
    assert_equal(request(stream, "info"), "None,localhost,False")
    server^.stop()


# ===----------------------------------------------------------------------=== #
# Streams that end or stall
# ===----------------------------------------------------------------------=== #


def test_truncated_stream_is_an_error() raises:
    var server = Server()
    var stream = connect(new_config(), "localhost", server.port)
    stream.write("truncate\n")
    # What arrived before the stream was cut is still delivered.
    var buf = List[UInt8](length=64, fill=0)
    var n = stream.read(buf)
    assert_equal(String(from_utf8=Span(buf)[:n]), "partial")
    try:
        _ = stream.read(buf)
    except e:
        assert_equal(error_code(e), RustlsResult.UNEXPECTED_EOF)
        server^.stop()
        return
    raise Error("reading a truncated stream should have failed")


def test_read_after_clean_close() raises:
    var server = Server()
    var stream = connect(new_config(), "localhost", server.port)
    assert_equal(request(stream, "echo bye"), "bye")
    var buf = List[UInt8](length=8, fill=0)
    assert_equal(stream.read(buf), 0)
    server^.stop()


def test_timeout() raises:
    var server = Server()
    var tcp = TcpStream("localhost", server.port)
    tcp.set_timeout(milliseconds=200)
    var stream = TlsStream(ClientConnection(new_config(), "localhost"), tcp^)
    stream.write("silent\n")
    var buf = List[UInt8](length=8, fill=0)
    # The stream still works after a timeout.
    for _ in range(2):
        try:
            _ = stream.read(buf)
        except e:
            assert_true(e.is_timeout(), String(e))
            continue
        raise Error("reading should have timed out")
    server^.stop()


struct SlowTransport(Transport):
    """Moves a few bytes at a time and times out on every other call."""

    var tcp: TcpStream
    var calls: Int

    def __init__(out self, var tcp: TcpStream):
        self.tcp = tcp^
        self.calls = 0

    def _step(mut self) raises IoError:
        self.calls += 1
        if self.calls % 2 == 1:
            raise IoError(ErrNo.EAGAIN.value)

    def read(mut self, buf: MutSpan[UInt8, _]) raises IoError -> Int:
        self._step()
        return self.tcp.read(buf[: min(len(buf), 7)])

    def write(mut self, data: ImmSpan[UInt8, _]) raises IoError -> Int:
        self._step()
        return self.tcp.write(data[: min(len(data), 7)])


def test_resuming_after_timeouts() raises:
    var server = Server()
    var stream = TlsStream(
        ClientConnection(new_config(), "localhost"), SlowTransport(TcpStream("localhost", server.port))
    )
    var timeouts = 0
    try:
        stream.write("echo slowly\n")
    except e:
        assert_true(e.is_timeout(), String(e))
        timeouts += 1
    # The data is queued, so it only has to be flushed.
    while stream.conn.is_handshaking() or stream.conn.wants_write():
        try:
            stream.handshake()
            stream.flush()
        except e:
            assert_true(e.is_timeout(), String(e))
            timeouts += 1

    var reply = List[UInt8]()
    var buf = List[UInt8](length=64, fill=0)
    while True:
        try:
            var n = stream.read(buf)
            if n == 0:
                break
            reply.extend(Span(buf)[:n])
        except e:
            assert_true(e.is_timeout(), String(e))
            timeouts += 1
    assert_equal(String(from_utf8=reply), "slowly")
    assert_true(timeouts > 100)
    server^.stop()


def test_writing_to_a_closed_socket_is_an_error() raises:
    var server = Server()
    var stream = connect(new_config(), "localhost", server.port)
    server^.stop()
    # The first writes may still fit in the socket's buffer. Without `SO_NOSIGPIPE` or `MSG_NOSIGNAL` this would kill
    # the process.
    for _ in range(1000):
        try:
            stream.write("more data\n")
        except e:
            assert_false(e.is_timeout())
            assert_false(e.code())
            return
    raise Error("writing should have failed")


# ===----------------------------------------------------------------------=== #
# Invalid input
# ===----------------------------------------------------------------------=== #


def test_connection_errors() raises:
    var config = new_config()
    var error = connect_error(config, "localhost\0.example.com", 443)
    assert_equal(error_code(error), RustlsResult.INVALID_DNS_NAME_ERROR)
    error = connect_error(config, "not a name", 443)
    assert_equal(error_code(error), RustlsResult.INVALID_DNS_NAME_ERROR)

    # `.invalid` is reserved, so it never resolves.
    error = connect_error(config, "rustle.invalid", 443)
    assert_true(String(error).startswith("could not resolve"), String(error))

    # Nothing listens on the port any more.
    var server = Server()
    var port = server.port
    server^.stop()
    error = connect_error(config, "localhost", port)
    assert_true("(errno " in String(error), String(error))


def test_configuration_errors() raises:
    var provider = CryptoProvider()

    try:
        _ = ClientConfigBuilder(provider).build()
        raise Error("building without a verifier should have failed")
    except e:
        assert_true("RUSTLS_RESULT_NO_SERVER_CERT_VERIFIER" in String(e), String(e))

    try:
        _ = ServerCertVerifier.with_roots(provider, RootCertStoreBuilder().build())
        raise Error("building a verifier without roots should have failed")
    except e:
        assert_true("RUSTLS_RESULT_" in String(e), String(e))

    try:
        _ = RootCertStore.from_file("test/data/missing.pem")
        raise Error("loading a missing file should have failed")
    except e:
        assert_true("RUSTLS_RESULT_" in String(e), String(e))

    try:
        _ = RootCertStore.from_pem("not a certificate".as_bytes())
        raise Error("loading an invalid certificate should have failed")
    except e:
        assert_true("RUSTLS_RESULT_CERTIFICATE_PARSE_ERROR" in String(e), String(e))

    try:
        _ = CertifiedKey(
            provider,
            cert_chain_pem=read_file("test/data/localhost-cert.pem"),
            private_key_pem="not a key".as_bytes(),
        )
        raise Error("loading an invalid key should have failed")
    except e:
        assert_true("RUSTLS_RESULT_PRIVATE_KEY_PARSE_ERROR" in String(e), String(e))


def test_invalid_settings_are_rejected() raises:
    var provider = CryptoProvider()
    try:
        _ = ClientConfigBuilder(provider, List[TlsVersion]())
        raise Error("an empty list of versions should have failed")
    except e:
        assert_true("RUSTLS_RESULT_INVALID_PARAMETER" in String(e), String(e))

    var builder = new_builder(provider)
    for length in [0, 256]:
        try:
            builder.set_alpn_protocols([String("x") * length])
            raise Error("a protocol name of ", length, " bytes should have failed")
        except e:
            assert_true("RUSTLS_RESULT_INVALID_PARAMETER" in String(e), String(e))
    builder.set_alpn_protocols([String("x") * 255])


def test_provider() raises:
    var provider = CryptoProvider()
    var names = List[String]()
    for suite in provider.cipher_suites():
        names.append(suite.name.copy())
        assert_equal(suite.version == TlsVersion.TLS_1_3, suite.name.startswith("TLS13_"))
    assert_true("TLS13_AES_256_GCM_SHA384" in names)

    var a = List[UInt8](length=32, fill=0)
    var b = List[UInt8](length=32, fill=0)
    provider.fill_random(a)
    provider.fill_random(b)
    assert_false(a == b)
    assert_true(version().startswith("rustls-ffi/"))


def main() raises:
    run_suite(TestSuite.discover_tests[__functions_in_module()]())
