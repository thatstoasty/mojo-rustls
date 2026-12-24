"""Tests for `rustle.rustls`, the raw bindings to the rustls-ffi C API.

The handshake tests connect a client to a server through in-memory buffers, so they need no network.
"""
from harness import run_suite
from rustle.rustls.acceptor import (
    rustls_accepted,
    rustls_accepted_alert,
    rustls_accepted_alpn,
    rustls_accepted_free,
    rustls_accepted_into_connection,
    rustls_accepted_server_name,
    rustls_acceptor_accept,
    rustls_acceptor_free,
    rustls_acceptor_new,
    rustls_acceptor_read_tls,
)
from rustle.rustls.api import rustls
from rustle.rustls.certificate import (
    rustls_certified_key,
    rustls_certified_key_build_with_signing_key,
    rustls_certified_key_free,
    rustls_certified_key_keys_match,
    rustls_signing_key,
)
from rustle.rustls.ciphersuite import rustls_supported_ciphersuite_get_name, rustls_supported_ciphersuite_get_suite
from rustle.rustls.client import (
    rustls_client_config,
    rustls_client_config_builder,
    rustls_client_config_builder_build,
    rustls_client_config_builder_dangerous_set_certificate_verifier,
    rustls_client_config_builder_new_custom,
    rustls_client_config_builder_set_alpn_protocols,
    rustls_client_config_builder_set_key_log,
    rustls_client_config_builder_set_server_verifier,
    rustls_client_config_free,
    rustls_client_connection_new,
)
from rustle.rustls.connection import (
    RUSTLS_HANDSHAKE_KIND_FULL,
    rustls_connection,
    rustls_connection_free,
    rustls_connection_get_alpn_protocol,
    rustls_connection_get_negotiated_ciphersuite_name,
    rustls_connection_get_protocol_version,
    rustls_connection_handshake_kind,
    rustls_connection_is_handshaking,
    rustls_connection_process_new_packets,
    rustls_connection_read,
    rustls_connection_read_tls,
    rustls_connection_wants_write,
    rustls_connection_write,
    rustls_connection_write_tls,
    rustls_connection_write_tls_vectored,
    rustls_handshake_kind_str,
)
from rustle.rustls.crypto_provider import (
    rustls_aws_lc_rs_crypto_provider,
    rustls_crypto_provider,
    rustls_crypto_provider_ciphersuites_get,
    rustls_crypto_provider_ciphersuites_len,
    rustls_crypto_provider_free,
    rustls_crypto_provider_load_key,
    rustls_crypto_provider_random,
    rustls_ring_crypto_provider,
)
from rustle.rustls.io import rustls_io_result, rustls_iovec
from rustle.rustls.log import rustls_log_level_str
from rustle.rustls.result import (
    RUSTLS_RESULT_ACCEPTOR_NOT_READY,
    RUSTLS_RESULT_CERT_UNKNOWN_ISSUER,
    RUSTLS_RESULT_OK,
    RUSTLS_RESULT_PLAINTEXT_EMPTY,
    rustls_error,
    rustls_result,
    rustls_result_is_cert_error,
)
from rustle.rustls.root_cert_store import (
    rustls_root_cert_store,
    rustls_root_cert_store_builder_add_pem,
    rustls_root_cert_store_builder_build,
    rustls_root_cert_store_builder_free,
    rustls_root_cert_store_builder_new,
    rustls_root_cert_store_free,
)
from rustle.rustls.server import (
    rustls_client_hello,
    rustls_server_config,
    rustls_server_config_builder,
    rustls_server_config_builder_build,
    rustls_server_config_builder_new_custom,
    rustls_server_config_builder_set_alpn_protocols,
    rustls_server_config_builder_set_certified_keys,
    rustls_server_config_builder_set_hello_callback,
    rustls_server_config_free,
    rustls_server_connection_get_server_name,
    rustls_server_connection_new,
)
from rustle.rustls.slice import rustls_slice_bytes, rustls_str
from rustle.rustls.types import RUSTLS_LINK_STATIC, ImmExternalPointer, MutExternalPointer
from rustle.rustls.verifier import (
    rustls_server_cert_verifier,
    rustls_server_cert_verifier_free,
    rustls_verify_server_cert_params,
    rustls_verify_server_cert_user_data,
    rustls_web_pki_server_cert_verifier_builder_build,
    rustls_web_pki_server_cert_verifier_builder_free,
    rustls_web_pki_server_cert_verifier_builder_new_with_provider,
)
from rustle.rustls.version import (
    RUSTLS_ALL_VERSIONS,
    RUSTLS_DEFAULT_VERSIONS,
    RUSTLS_TLS_VERSION_TLSV1_3,
    RUSTLS_VERSION_MAJOR,
    RUSTLS_VERSION_MINOR,
    RUSTLS_VERSION_PATCH,
    rustls_version,
)
from std.ffi import c_char, c_int, c_size_t
from std.os import abort
from std.pathlib import Path
from std.testing import TestSuite, assert_equal, assert_false, assert_raises, assert_true


# ===----------------------------------------------------------------------=== #
# Helpers
# ===----------------------------------------------------------------------=== #


def to_string(s: rustls_str) -> String:
    if not s.data:
        return ""
    return String(
        StringSpan(unsafe_from_utf8=Span(unsafe_ptr=s.data.value().unsafe_bitcast[UInt8](), length=Int(s.len)))
    )


def to_string(s: rustls_slice_bytes) -> String:
    if not s.data:
        return ""
    return String(StringSpan(unsafe_from_utf8=Span(unsafe_ptr=s.data.value(), length=Int(s.len))))


def error_message(result: rustls_result) -> String:
    var buf = List[c_char](length=256, fill=0)
    var n: c_size_t = 0
    rustls_error(result, buf.unsafe_ptr(), c_size_t(len(buf)), Pointer(to=n))
    return String(StringSpan(unsafe_from_utf8=Span(unsafe_ptr=buf.unsafe_ptr().unsafe_bitcast[UInt8](), length=Int(n))))


def check(result: rustls_result) raises:
    if result != RUSTLS_RESULT_OK:
        raise Error(t"rustls error {result}: {error_message(result)}")


struct Pipe(Movable):
    """The bytes in flight in one direction, passed to the I/O callbacks as their userdata."""

    var data: List[UInt8]
    var calls: Int

    def __init__(out self):
        self.data = []
        self.calls = 0


def write_to_pipe(
    userdata: Optional[MutExternalPointer[NoneType]],
    buf: ImmExternalPointer[UInt8],
    n: c_size_t,
    out_n: MutExternalPointer[c_size_t],
) abi("C") -> rustls_io_result:
    ref pipe = userdata.value().unsafe_bitcast[Pipe]()[]
    pipe.data.extend(Span(unsafe_ptr=buf, length=Int(n)))
    pipe.calls += 1
    out_n[] = n
    return 0


def write_vectored_to_pipe(
    userdata: Optional[MutExternalPointer[NoneType]],
    iov: ImmExternalPointer[rustls_iovec],
    count: c_size_t,
    out_n: MutExternalPointer[c_size_t],
) abi("C") -> rustls_io_result:
    ref pipe = userdata.value().unsafe_bitcast[Pipe]()[]
    var total: c_size_t = 0
    for i in range(Int(count)):
        var entry = iov.unsafe_offset(i)[]
        if entry.iov_base:
            pipe.data.extend(Span(unsafe_ptr=entry.iov_base.value().unsafe_bitcast[UInt8](), length=Int(entry.iov_len)))
            total += entry.iov_len
    pipe.calls += 1
    out_n[] = total
    return 0


def read_from_pipe(
    userdata: Optional[MutExternalPointer[NoneType]],
    buf: MutExternalPointer[UInt8],
    n: c_size_t,
    out_n: MutExternalPointer[c_size_t],
) abi("C") -> rustls_io_result:
    ref pipe = userdata.value().unsafe_bitcast[Pipe]()[]
    var count = min(Int(n), len(pipe.data))
    for i in range(count):
        buf.unsafe_offset(i).unsafe_write(pipe.data[i])
    var rest = List[UInt8]()
    for i in range(count, len(pipe.data)):
        rest.append(pipe.data[i])
    pipe.data = rest^
    pipe.calls += 1
    out_n[] = c_size_t(count)
    return 0


def send(conn: MutExternalPointer[rustls_connection], mut pipe: Pipe, vectored: Bool = False) raises:
    """Moves all the TLS data that `conn` wants to write into `pipe`."""
    var n: c_size_t = 0
    while rustls_connection_wants_write(conn):
        var userdata = Pointer(to=pipe).unsafe_bitcast[NoneType]()
        var rc: rustls_io_result
        if vectored:
            rc = rustls_connection_write_tls_vectored(conn, write_vectored_to_pipe, userdata, Pointer(to=n))
        else:
            rc = rustls_connection_write_tls(conn, write_to_pipe, userdata, Pointer(to=n))
        assert_equal(rc, 0)
        assert_true(n > 0)


def receive(conn: MutExternalPointer[rustls_connection], mut pipe: Pipe) raises -> rustls_result:
    """Feeds everything in `pipe` to `conn`. Returns the first error from processing it."""
    var n: c_size_t = 0
    while len(pipe.data) > 0:
        var rc = rustls_connection_read_tls(
            conn, read_from_pipe, Pointer(to=pipe).unsafe_bitcast[NoneType](), Pointer(to=n)
        )
        assert_equal(rc, 0)
        var result = rustls_connection_process_new_packets(conn)
        if result != RUSTLS_RESULT_OK:
            return result
    return RUSTLS_RESULT_OK


def handshake(
    client: MutExternalPointer[rustls_connection], server: MutExternalPointer[rustls_connection], vectored: Bool = False
) raises -> rustls_result:
    """Runs the handshake to completion. Returns the client's first error."""
    var to_server = Pipe()
    var to_client = Pipe()
    for _ in range(10):
        send(client, to_server, vectored)
        check(receive(server, to_server))
        send(server, to_client, vectored)
        var result = receive(client, to_client)
        if result != RUSTLS_RESULT_OK:
            return result
        if not rustls_connection_is_handshaking(client) and not rustls_connection_is_handshaking(server):
            return RUSTLS_RESULT_OK
    raise Error("the handshake did not finish")


def transfer(
    sender: MutExternalPointer[rustls_connection], receiver: MutExternalPointer[rustls_connection], message: String
) raises -> String:
    """Sends `message` over the connection and returns what arrives."""
    var n: c_size_t = 0
    check(
        rustls_connection_write(sender, message.as_bytes().unsafe_ptr(), c_size_t(message.byte_length()), Pointer(to=n))
    )
    assert_equal(Int(n), message.byte_length())
    var pipe = Pipe()
    send(sender, pipe)
    check(receive(receiver, pipe))
    var buf = List[UInt8](length=1024, fill=0)
    check(rustls_connection_read(receiver, buf.unsafe_ptr(), c_size_t(len(buf)), Pointer(to=n)))
    var received = String(StringSpan(unsafe_from_utf8=Span(unsafe_ptr=buf.unsafe_ptr(), length=Int(n))))
    # Nothing is left to read.
    assert_equal(
        rustls_connection_read(receiver, buf.unsafe_ptr(), c_size_t(len(buf)), Pointer(to=n)),
        RUSTLS_RESULT_PLAINTEXT_EMPTY,
    )
    return received


def load_certified_key(
    provider: ImmExternalPointer[rustls_crypto_provider],
) raises -> ImmExternalPointer[rustls_certified_key]:
    var cert = Path("test/data/localhost-cert.pem").read_bytes()
    var key = Path("test/data/localhost-key.pem").read_bytes()
    var signing_key = Optional[MutExternalPointer[rustls_signing_key]](None)
    check(rustls_crypto_provider_load_key(provider, key.unsafe_ptr(), c_size_t(len(key)), Pointer(to=signing_key)))
    var certified_key = Optional[ImmExternalPointer[rustls_certified_key]](None)
    # Takes ownership of the signing key.
    check(
        rustls_certified_key_build_with_signing_key(
            cert.unsafe_ptr(), c_size_t(len(cert)), signing_key.value(), Pointer(to=certified_key)
        )
    )
    return certified_key.value()


def alpn_slice(protocol: StaticString) -> rustls_slice_bytes:
    return rustls_slice_bytes(
        protocol.unsafe_ptr().unsafe_origin_cast[ImmUntrackedOrigin](), c_size_t(protocol.byte_length())
    )


def new_server_builder(
    provider: ImmExternalPointer[rustls_crypto_provider],
) raises -> MutExternalPointer[rustls_server_config_builder]:
    var versions = materialize[RUSTLS_DEFAULT_VERSIONS]()
    var builder = Optional[MutExternalPointer[rustls_server_config_builder]](None)
    check(rustls_server_config_builder_new_custom(provider, versions.unsafe_ptr(), 2, Pointer(to=builder)))
    var protocols: List[rustls_slice_bytes] = [alpn_slice("h2"), alpn_slice("http/1.1")]
    check(
        rustls_server_config_builder_set_alpn_protocols(
            builder.value(), protocols.unsafe_ptr(), c_size_t(len(protocols))
        )
    )
    return builder.value()


def build_server_config(
    builder: MutExternalPointer[rustls_server_config_builder],
) raises -> ImmExternalPointer[rustls_server_config]:
    var config = Optional[ImmExternalPointer[rustls_server_config]](None)
    check(rustls_server_config_builder_build(builder, Pointer(to=config)))
    return config.value()


def new_server_config(
    provider: ImmExternalPointer[rustls_crypto_provider],
) raises -> ImmExternalPointer[rustls_server_config]:
    var builder = new_server_builder(provider)
    var keys: List[ImmExternalPointer[rustls_certified_key]] = [load_certified_key(provider)]
    check(rustls_server_config_builder_set_certified_keys(builder, keys.unsafe_ptr(), 1))
    rustls_certified_key_free(keys[0])
    return build_server_config(builder)


def new_client_builder(
    provider: ImmExternalPointer[rustls_crypto_provider],
) raises -> MutExternalPointer[rustls_client_config_builder]:
    var versions = materialize[RUSTLS_DEFAULT_VERSIONS]()
    var builder = Optional[MutExternalPointer[rustls_client_config_builder]](None)
    check(rustls_client_config_builder_new_custom(provider, versions.unsafe_ptr(), 2, Pointer(to=builder)))
    var protocols: List[rustls_slice_bytes] = [alpn_slice("http/1.1")]
    check(rustls_client_config_builder_set_alpn_protocols(builder.value(), protocols.unsafe_ptr(), 1))
    return builder.value()


def trust_ca(
    builder: MutExternalPointer[rustls_client_config_builder],
    provider: ImmExternalPointer[rustls_crypto_provider],
    ca_path: String,
) raises:
    """Makes the client verify servers against the root certificate in `ca_path`."""
    var ca = Path(ca_path).read_bytes()
    var store_builder = rustls_root_cert_store_builder_new().value()
    check(rustls_root_cert_store_builder_add_pem(store_builder, ca.unsafe_ptr(), c_size_t(len(ca)), True))
    var store = Optional[ImmExternalPointer[rustls_root_cert_store]](None)
    check(rustls_root_cert_store_builder_build(store_builder, Pointer(to=store)))
    rustls_root_cert_store_builder_free(store_builder)

    var verifier_builder = rustls_web_pki_server_cert_verifier_builder_new_with_provider(
        provider, store.value()
    ).value()
    var verifier = Optional[MutExternalPointer[rustls_server_cert_verifier]](None)
    check(rustls_web_pki_server_cert_verifier_builder_build(verifier_builder, Pointer(to=verifier)))
    rustls_web_pki_server_cert_verifier_builder_free(verifier_builder)
    rustls_root_cert_store_free(store.value())

    rustls_client_config_builder_set_server_verifier(builder, verifier.value())
    rustls_server_cert_verifier_free(verifier.value())


def new_client(
    builder: MutExternalPointer[rustls_client_config_builder],
) raises -> MutExternalPointer[rustls_connection]:
    """Builds the config and connects to `localhost` with it. Consumes `builder`."""
    var config = Optional[ImmExternalPointer[rustls_client_config]](None)
    check(rustls_client_config_builder_build(builder, Pointer(to=config)))
    var name = String("localhost")
    var conn = Optional[MutExternalPointer[rustls_connection]](None)
    check(rustls_client_connection_new(config.value(), name.as_c_string_span().ptr(), Pointer(to=conn)))
    # The connection keeps its own reference.
    rustls_client_config_free(config.value())
    return conn.value()


def new_server(config: ImmExternalPointer[rustls_server_config]) raises -> MutExternalPointer[rustls_connection]:
    """Creates a server connection. Consumes `config`."""
    var conn = Optional[MutExternalPointer[rustls_connection]](None)
    check(rustls_server_connection_new(config, Pointer(to=conn)))
    rustls_server_config_free(config)
    return conn.value()


def alpn_protocol(conn: MutExternalPointer[rustls_connection]) -> String:
    var data = Optional[ImmExternalPointer[UInt8]](None)
    var length: c_size_t = 0
    rustls_connection_get_alpn_protocol(conn, Pointer(to=data), Pointer(to=length))
    return to_string(rustls_slice_bytes(data, length))


# ===----------------------------------------------------------------------=== #
# Library
# ===----------------------------------------------------------------------=== #


def test_version_matches_bindings() raises:
    var expected = String(t"rustls-ffi/{RUSTLS_VERSION_MAJOR}.{RUSTLS_VERSION_MINOR}.{RUSTLS_VERSION_PATCH}/")
    assert_true(to_string(rustls_version()).startswith(expected), to_string(rustls_version()))


def test_version_arrays_match_library() raises:
    comptime if RUSTLS_LINK_STATIC:
        return
    else:
        var all_versions = materialize[RUSTLS_ALL_VERSIONS]()
        var default_versions = materialize[RUSTLS_DEFAULT_VERSIONS]()
        ref lib = rustls().lib
        assert_equal(lib.get_symbol[c_size_t]("RUSTLS_ALL_VERSIONS_LEN").value()[], 2)
        assert_equal(lib.get_symbol[c_size_t]("RUSTLS_DEFAULT_VERSIONS_LEN").value()[], 2)
        for i in range(2):
            assert_equal(lib.get_symbol[UInt16]("RUSTLS_ALL_VERSIONS").value().unsafe_offset(i)[], all_versions[i])
            assert_equal(
                lib.get_symbol[UInt16]("RUSTLS_DEFAULT_VERSIONS").value().unsafe_offset(i)[], default_versions[i]
            )


def test_error_messages() raises:
    assert_true("issuer" in error_message(RUSTLS_RESULT_CERT_UNKNOWN_ISSUER).lower())
    assert_true(rustls_result_is_cert_error(RUSTLS_RESULT_CERT_UNKNOWN_ISSUER))
    assert_false(rustls_result_is_cert_error(RUSTLS_RESULT_OK))


def test_strings_returned_by_value() raises:
    assert_equal(to_string(rustls_log_level_str(1)), "ERROR")
    assert_equal(to_string(rustls_handshake_kind_str(RUSTLS_HANDSHAKE_KIND_FULL)).lower(), "full")


def test_missing_optional_function_raises() raises:
    # With static linking a missing function is a link error instead.
    comptime if not RUSTLS_LINK_STATIC:
        with assert_raises(contains="rustls_ring_crypto_provider is not available"):
            _ = rustls_ring_crypto_provider()


# ===----------------------------------------------------------------------=== #
# Crypto provider
# ===----------------------------------------------------------------------=== #


def test_crypto_provider() raises:
    var provider = rustls_aws_lc_rs_crypto_provider().value()
    var count = rustls_crypto_provider_ciphersuites_len(provider)
    assert_true(count > 0)
    var suite = rustls_crypto_provider_ciphersuites_get(provider, 0).value()
    assert_true(to_string(rustls_supported_ciphersuite_get_name(suite)).startswith("TLS"))
    assert_true(rustls_supported_ciphersuite_get_suite(suite) != 0)
    assert_false(Bool(rustls_crypto_provider_ciphersuites_get(provider, count)))

    var random = List[UInt8](length=32, fill=0)
    check(rustls_crypto_provider_random(provider, random.unsafe_ptr(), 32))
    assert_true(random != List[UInt8](length=32, fill=0))
    rustls_crypto_provider_free(provider)


def test_certified_key() raises:
    var provider = rustls_aws_lc_rs_crypto_provider().value()
    var key = load_certified_key(provider)
    check(rustls_certified_key_keys_match(key))
    rustls_certified_key_free(key)
    rustls_crypto_provider_free(provider)


# ===----------------------------------------------------------------------=== #
# Connections
# ===----------------------------------------------------------------------=== #


def check_connection(vectored: Bool) raises:
    var provider = rustls_aws_lc_rs_crypto_provider().value()
    var builder = new_client_builder(provider)
    trust_ca(builder, provider, "test/data/ca.pem")
    var client = new_client(builder)
    var server = new_server(new_server_config(provider))
    rustls_crypto_provider_free(provider)

    assert_true(rustls_connection_is_handshaking(client))
    check(handshake(client, server, vectored))

    assert_equal(Int(rustls_connection_get_protocol_version(client)), Int(RUSTLS_TLS_VERSION_TLSV1_3))
    assert_equal(rustls_connection_handshake_kind(client), RUSTLS_HANDSHAKE_KIND_FULL)
    assert_true(to_string(rustls_connection_get_negotiated_ciphersuite_name(client)).startswith("TLS13_"))
    assert_equal(alpn_protocol(client), "http/1.1")
    assert_equal(to_string(rustls_server_connection_get_server_name(server)), "localhost")

    assert_equal(transfer(client, server, "hello from the client"), "hello from the client")
    assert_equal(transfer(server, client, "hello from the server"), "hello from the server")

    rustls_connection_free(client)
    rustls_connection_free(server)


def test_handshake_and_data() raises:
    check_connection(vectored=False)


def test_handshake_and_data_with_vectored_writes() raises:
    check_connection(vectored=True)


def test_untrusted_server_is_rejected() raises:
    var provider = rustls_aws_lc_rs_crypto_provider().value()
    var builder = new_client_builder(provider)
    # The server's own certificate is not the root that signed it.
    trust_ca(builder, provider, "test/data/localhost-cert.pem")
    var client = new_client(builder)
    var server = new_server(new_server_config(provider))
    rustls_crypto_provider_free(provider)

    assert_true(rustls_result_is_cert_error(handshake(client, server)))

    rustls_connection_free(client)
    rustls_connection_free(server)


def accept_localhost(
    userdata: rustls_verify_server_cert_user_data, params: ImmExternalPointer[rustls_verify_server_cert_params]
) abi("C") -> UInt32:
    if to_string(params[].server_name) == "localhost" and params[].end_entity_cert_der.len > 0:
        return RUSTLS_RESULT_OK
    return RUSTLS_RESULT_CERT_UNKNOWN_ISSUER


def reject_all(
    userdata: rustls_verify_server_cert_user_data, params: ImmExternalPointer[rustls_verify_server_cert_params]
) abi("C") -> UInt32:
    return RUSTLS_RESULT_CERT_UNKNOWN_ISSUER


def test_certificate_verifier_callback() raises:
    var provider = rustls_aws_lc_rs_crypto_provider().value()
    var accepting = new_client_builder(provider)
    check(rustls_client_config_builder_dangerous_set_certificate_verifier(accepting, accept_localhost))
    var client = new_client(accepting)
    var server = new_server(new_server_config(provider))
    check(handshake(client, server))
    rustls_connection_free(client)
    rustls_connection_free(server)

    var rejecting = new_client_builder(provider)
    check(rustls_client_config_builder_dangerous_set_certificate_verifier(rejecting, reject_all))
    client = new_client(rejecting)
    server = new_server(new_server_config(provider))
    assert_equal(handshake(client, server), RUSTLS_RESULT_CERT_UNKNOWN_ISSUER)
    rustls_connection_free(client)
    rustls_connection_free(server)
    rustls_crypto_provider_free(provider)


def discard_key_material(
    label: rustls_str,
    client_random: ImmExternalPointer[UInt8],
    client_random_len: c_size_t,
    secret: ImmExternalPointer[UInt8],
    secret_len: c_size_t,
) abi("C"):
    # The callback has no userdata and cannot raise, so stop the process if the arguments are garbled.
    if client_random_len != 32 or secret_len < 32 or "_" not in to_string(label):
        abort("key log callback received unexpected arguments")


def log_traffic_secrets(label: rustls_str) abi("C") -> c_int:
    return 1 if "TRAFFIC" in to_string(label) else 0


def test_key_log_callbacks() raises:
    """Covers callbacks that take a struct by value, and a nullable callback."""
    var provider = rustls_aws_lc_rs_crypto_provider().value()
    for filtered in [False, True]:
        var builder = new_client_builder(provider)
        trust_ca(builder, provider, "test/data/ca.pem")
        if filtered:
            check(rustls_client_config_builder_set_key_log(builder, discard_key_material, log_traffic_secrets))
        else:
            check(rustls_client_config_builder_set_key_log(builder, discard_key_material, None))
        var client = new_client(builder)
        var server = new_server(new_server_config(provider))
        check(handshake(client, server))
        rustls_connection_free(client)
        rustls_connection_free(server)
    rustls_crypto_provider_free(provider)


def select_no_key(
    userdata: Optional[MutExternalPointer[NoneType]], hello: ImmExternalPointer[rustls_client_hello]
) abi("C") -> Optional[ImmExternalPointer[rustls_certified_key]]:
    return None


def test_client_hello_callback_returning_null() raises:
    var provider = rustls_aws_lc_rs_crypto_provider().value()
    var client_builder = new_client_builder(provider)
    trust_ca(client_builder, provider, "test/data/ca.pem")
    var client = new_client(client_builder)
    var server_builder = new_server_builder(provider)
    check(rustls_server_config_builder_set_hello_callback(server_builder, select_no_key))
    var server = new_server(build_server_config(server_builder))
    rustls_crypto_provider_free(provider)

    # Without a certificate the server cannot continue.
    with assert_raises(contains="rustls error"):
        _ = handshake(client, server)
    rustls_connection_free(client)
    rustls_connection_free(server)


def test_acceptor() raises:
    var provider = rustls_aws_lc_rs_crypto_provider().value()
    var builder = new_client_builder(provider)
    trust_ca(builder, provider, "test/data/ca.pem")
    var client = new_client(builder)

    var acceptor = rustls_acceptor_new().value()
    var accepted = Optional[MutExternalPointer[rustls_accepted]](None)
    var alert = Optional[MutExternalPointer[rustls_accepted_alert]](None)
    assert_equal(
        rustls_acceptor_accept(acceptor, Pointer(to=accepted), Pointer(to=alert)), RUSTLS_RESULT_ACCEPTOR_NOT_READY
    )

    var pipe = Pipe()
    send(client, pipe)
    var n: c_size_t = 0
    while len(pipe.data) > 0:
        assert_equal(
            rustls_acceptor_read_tls(
                acceptor, read_from_pipe, Pointer(to=pipe).unsafe_bitcast[NoneType](), Pointer(to=n)
            ),
            0,
        )
    check(rustls_acceptor_accept(acceptor, Pointer(to=accepted), Pointer(to=alert)))
    assert_equal(to_string(rustls_accepted_server_name(accepted.value())), "localhost")
    assert_equal(to_string(rustls_accepted_alpn(accepted.value(), 0)), "http/1.1")
    assert_equal(to_string(rustls_accepted_alpn(accepted.value(), 1)), "")

    var config = new_server_config(provider)
    var server = Optional[MutExternalPointer[rustls_connection]](None)
    check(rustls_accepted_into_connection(accepted.value(), config, Pointer(to=server), Pointer(to=alert)))
    rustls_server_config_free(config)
    rustls_accepted_free(accepted.value())
    rustls_acceptor_free(acceptor)
    rustls_crypto_provider_free(provider)

    check(handshake(client, server.value()))
    assert_equal(transfer(client, server.value(), "accepted"), "accepted")
    rustls_connection_free(client)
    rustls_connection_free(server.value())


def main() raises:
    run_suite(TestSuite.discover_tests[__functions_in_module()]())
