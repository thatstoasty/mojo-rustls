"""TLS connections, without any I/O of their own.

Most programs want `TlsStream`, which runs a connection over a socket. Use `ClientConnection` or `ServerConnection` directly to
control when bytes move, e.g. in an event loop.
"""
from rustle.client import ClientConfig
from rustle.error import IoError, RustlsError, raise_if_error
from rustle.result import RustlsResult
from rustle.rustls.certificate import rustls_certificate_get_der
from rustle.rustls.client import rustls_client_connection_new
from rustle.rustls.connection import (
    RUSTLS_HANDSHAKE_KIND_FULL,
    RUSTLS_HANDSHAKE_KIND_FULL_WITH_HELLO_RETRY_REQUEST,
    RUSTLS_HANDSHAKE_KIND_RESUMED,
    RUSTLS_HANDSHAKE_KIND_UNKNOWN,
    rustls_connection,
    rustls_connection_free,
    rustls_connection_get_alpn_protocol,
    rustls_connection_get_negotiated_ciphersuite_name,
    rustls_connection_get_negotiated_key_exchange_group_name,
    rustls_connection_get_peer_certificate,
    rustls_connection_get_protocol_version,
    rustls_connection_handshake_kind,
    rustls_connection_is_handshaking,
    rustls_connection_process_new_packets,
    rustls_connection_read,
    rustls_connection_read_tls,
    rustls_connection_send_close_notify,
    rustls_connection_set_buffer_limit,
    rustls_connection_wants_read,
    rustls_connection_wants_write,
    rustls_connection_write,
    rustls_connection_write_tls,
    rustls_handshake_kind_str,
)
from rustle.rustls.server import rustls_server_connection_get_server_name, rustls_server_connection_new
from rustle.rustls.slice import rustls_slice_bytes
from rustle.rustls.types import ImmExternalPointer, MutExternalPointer
from rustle.server import ServerConfig
from rustle.transport import Transport, _read_callback, _write_callback
from rustle.util import _to_bytes, _to_string
from rustle.version import TlsVersion
from std.ffi import c_size_t


@fieldwise_init
struct HandshakeKind(Equatable, TrivialRegisterPassable, Writable):
    """How a connection's handshake went."""

    var value: UInt32
    """The `RUSTLS_HANDSHAKE_KIND_*` value."""

    comptime UNKNOWN = Self(RUSTLS_HANDSHAKE_KIND_UNKNOWN)
    """The kind is not known yet."""
    comptime FULL = Self(RUSTLS_HANDSHAKE_KIND_FULL)
    """A full handshake."""
    comptime FULL_WITH_HELLO_RETRY_REQUEST = Self(RUSTLS_HANDSHAKE_KIND_FULL_WITH_HELLO_RETRY_REQUEST)
    """A full handshake that took an extra round trip to agree on a key exchange group."""
    comptime RESUMED = Self(RUSTLS_HANDSHAKE_KIND_RESUMED)
    """An earlier session was resumed."""

    def write_to(self, mut writer: Some[Writer]):
        """Writes the kind's name.

        Args:
            writer: The writer to write to.
        """
        writer.write(_to_string(rustls_handshake_kind_str(self.value)))


trait Connection(Deinitable, Movable):
    """Either side of a TLS connection.

    It turns plaintext into TLS data and back. The caller moves the TLS data: `write_tls` while
    `wants_write()`, and `read_tls` followed by `process_new_packets` while `wants_read()`.
    """

    def unsafe_handle(self) -> MutExternalPointer[rustls_connection]:
        """Returns the underlying connection, for calling the functions in `rustle.rustls` directly.

        Returns:
            The connection. It is freed when this value is destroyed.
        """
        ...

    def is_handshaking(self) -> Bool:
        """Reports whether the handshake is still in progress.

        Returns:
            True until the handshake is complete.
        """
        return rustls_connection_is_handshaking(self.unsafe_handle())

    def wants_read(self) -> Bool:
        """Reports whether the connection needs TLS data from the peer.

        Returns:
            True if `read_tls` should be called.
        """
        return rustls_connection_wants_read(self.unsafe_handle())

    def wants_write(self) -> Bool:
        """Reports whether the connection has TLS data for the peer.

        Returns:
            True if `write_tls` should be called.
        """
        return rustls_connection_wants_write(self.unsafe_handle())

    def read_tls[T: Transport](mut self, mut transport: T) raises IoError -> Int:
        """Reads TLS data from the peer. Call `process_new_packets` afterwards.

        Parameters:
            T: The transport's type.

        Args:
            transport: The transport to read from. It is read at most once.

        Returns:
            The number of bytes read, or 0 at the end of the stream.

        Raises:
            IoError: If the transport fails, or if too much data was received without being read with `read`.
        """
        var n: c_size_t = 0
        var errno = rustls_connection_read_tls(
            self.unsafe_handle(), _read_callback[T], Pointer(to=transport).unsafe_bitcast[NoneType](), Pointer(to=n)
        )
        if errno != 0:
            raise IoError(errno)
        return Int(n)

    def write_tls[T: Transport](mut self, mut transport: T) raises IoError -> Int:
        """Writes pending TLS data to the peer.

        Parameters:
            T: The transport's type.

        Args:
            transport: The transport to write to. It is written to at most once.

        Returns:
            The number of bytes written. More may be pending; check `wants_write()`.

        Raises:
            IoError: If the transport fails.
        """
        var n: c_size_t = 0
        var errno = rustls_connection_write_tls(
            self.unsafe_handle(), _write_callback[T], Pointer(to=transport).unsafe_bitcast[NoneType](), Pointer(to=n)
        )
        if errno != 0:
            raise IoError(errno)
        return Int(n)

    def process_new_packets(mut self) raises RustlsError:
        """Processes the TLS data that `read_tls` received.

        Raises:
            RustlsError: If the data is invalid or the peer's certificate is rejected. The connection cannot be used
                after that, except that `write_tls` may have an alert to send that tells the peer why.
        """
        raise_if_error(rustls_connection_process_new_packets(self.unsafe_handle()))

    def read(mut self, buf: MutSpan[UInt8, _]) raises RustlsError -> Optional[Int]:
        """Reads plaintext that the peer sent.

        Args:
            buf: The buffer to store it in. It must not be empty.

        Returns:
            The number of bytes read, 0 if the peer closed the connection cleanly, or `None` if there is nothing to
            read until more TLS data arrives.

        Raises:
            RustlsError: If the stream ended without the peer closing the connection (`UNEXPECTED_EOF`), which can
                mean that an attacker cut it short.
        """
        assert len(buf) > 0, "the buffer must not be empty"
        var n: c_size_t = 0
        var result = RustlsResult(
            rustls_connection_read(self.unsafe_handle(), buf.unsafe_ptr(), c_size_t(len(buf)), Pointer(to=n))
        )
        if result == RustlsResult.PLAINTEXT_EMPTY:
            return None
        raise_if_error(result)
        return Int(n)

    def write(mut self, data: ImmSpan[UInt8, _]) raises RustlsError -> Int:
        """Encrypts plaintext for the peer. Call `write_tls` to send it.

        Data written during the handshake is kept until it is complete.

        Args:
            data: The plaintext.

        Returns:
            The number of bytes accepted, which is less than `len(data)` if the buffer limit is reached.

        Raises:
            RustlsError: If the connection has failed. The error is the one it failed with.
        """
        var n: c_size_t = 0
        var result = RustlsResult(
            rustls_connection_write(self.unsafe_handle(), data.unsafe_ptr(), c_size_t(len(data)), Pointer(to=n))
        )
        if result == RustlsResult.IO:
            # The connection failed earlier, but rustls-ffi does not say why. Processing reports the reason again.
            self.process_new_packets()
        raise_if_error(result)
        return Int(n)

    def send_close_notify(mut self):
        """Tells the peer that no more data will be sent. Call `write_tls` to send the message."""
        rustls_connection_send_close_notify(self.unsafe_handle())

    def set_buffer_limit(mut self, limit: Int):
        """Limits how much unsent data the connection holds. There is no limit by default.

        Args:
            limit: The limit in bytes, at least 1.
        """
        assert limit > 0, "the limit must be positive"
        rustls_connection_set_buffer_limit(self.unsafe_handle(), c_size_t(limit))

    def protocol_version(self) -> Optional[TlsVersion]:
        """Returns the protocol version in use.

        Returns:
            The version, or `None` if it is not agreed yet.
        """
        var value = rustls_connection_get_protocol_version(self.unsafe_handle())
        if value == 0:
            return None
        return TlsVersion(value)

    def cipher_suite(self) -> Optional[String]:
        """Returns the name of the cipher suite in use.

        Returns:
            The name, or `None` if it is not agreed yet.
        """
        var name = _to_string(rustls_connection_get_negotiated_ciphersuite_name(self.unsafe_handle()))
        if not name:
            return None
        return name^

    def key_exchange_group(self) -> Optional[String]:
        """Returns the name of the key exchange group in use, e.g. `X25519MLKEM768`.

        Returns:
            The name, or `None` if it is not agreed yet.
        """
        var name = _to_string(rustls_connection_get_negotiated_key_exchange_group_name(self.unsafe_handle()))
        if not name:
            return None
        return name^

    def alpn_protocol(self) -> Optional[String]:
        """Returns the application protocol (ALPN) that the two sides agreed on.

        Returns:
            The protocol name, or `None` if the handshake is in progress or the two have none in common.
        """
        var data = Optional[ImmExternalPointer[UInt8]](None)
        var length: c_size_t = 0
        rustls_connection_get_alpn_protocol(self.unsafe_handle(), Pointer(to=data), Pointer(to=length))
        if not data:
            return None
        return String(from_utf8_lossy=Span(unsafe_ptr=data.value(), length=Int(length)))

    def handshake_kind(self) -> HandshakeKind:
        """Returns how the handshake went, e.g. whether it resumed an earlier session.

        Returns:
            The kind of handshake.
        """
        return HandshakeKind(rustls_connection_handshake_kind(self.unsafe_handle()))

    def peer_certificates(self) raises RustlsError -> List[List[UInt8]]:
        """Returns the certificates that the peer presented.

        Returns:
            The DER-encoded certificates, starting with the peer's own. Empty if none arrived, as when
            a server does not ask the client for one.

        Raises:
            RustlsError: If a certificate cannot be read.
        """
        var certs = List[List[UInt8]]()
        while True:
            guard case .some(cert) = rustls_connection_get_peer_certificate(
                self.unsafe_handle(), c_size_t(len(certs))
            ) else:
                return certs^
            var data = Optional[ImmExternalPointer[UInt8]](None)
            var length: c_size_t = 0
            raise_if_error(rustls_certificate_get_der(cert, Pointer(to=data), Pointer(to=length)))
            certs.append(_to_bytes(rustls_slice_bytes(data, length)))


struct ClientConnection(Connection):
    """The client's side of a TLS connection."""

    var _handle: MutExternalPointer[rustls_connection]
    """The underlying connection."""

    def __init__(out self, config: ClientConfig, server_name: String) raises RustlsError:
        """Creates a connection. The handshake starts when its data is first written with `write_tls`.

        Args:
            config: The settings to use.
            server_name: The host name or IP address that the server's certificate must be for.

        Raises:
            RustlsError: If `server_name` is not a valid host name or IP address.
        """
        # C would read a name with a null byte only up to there, and check the certificate for that name.
        if "\0" in server_name:
            raise RustlsError(RustlsResult.INVALID_DNS_NAME_ERROR)
        var name = server_name.copy()
        var conn = Optional[MutExternalPointer[rustls_connection]](None)
        raise_if_error(rustls_client_connection_new(config._handle, name.as_c_string_span().ptr(), Pointer(to=conn)))
        self._handle = conn.value()

    def __deinit__(deinit self):
        """Releases the connection."""
        rustls_connection_free(self._handle)

    def unsafe_handle(self) -> MutExternalPointer[rustls_connection]:
        """Returns the underlying connection, for calling the functions in `rustle.rustls` directly.

        Returns:
            The connection. It is freed when this value is destroyed.
        """
        return self._handle


struct ServerConnection(Connection):
    """The server's side of a TLS connection.

    To choose the config by what the client asks for, use an `Acceptor` instead.
    """

    var _handle: MutExternalPointer[rustls_connection]
    """The underlying connection."""

    def __init__(out self, config: ServerConfig) raises RustlsError:
        """Creates a connection that waits for the client to start the handshake.

        Args:
            config: The settings to use.

        Raises:
            RustlsError: If the connection cannot be created.
        """
        var conn = Optional[MutExternalPointer[rustls_connection]](None)
        raise_if_error(rustls_server_connection_new(config._handle, Pointer(to=conn)))
        self._handle = conn.value()

    def __init__(out self, *, unsafe_handle: MutExternalPointer[rustls_connection]):
        """Takes ownership of a connection.

        Args:
            unsafe_handle: The connection, which must be a server's. Nothing else may free it.
        """
        self._handle = unsafe_handle

    def __deinit__(deinit self):
        """Releases the connection."""
        rustls_connection_free(self._handle)

    def unsafe_handle(self) -> MutExternalPointer[rustls_connection]:
        """Returns the underlying connection, for calling the functions in `rustle.rustls` directly.

        Returns:
            The connection. It is freed when this value is destroyed.
        """
        return self._handle

    def server_name(self) -> Optional[String]:
        """Returns the host name that the client wants to reach (SNI).

        Returns:
            The name, or `None` if the client sent none or its first message has not arrived yet.
        """
        var name = _to_string(rustls_server_connection_get_server_name(self._handle))
        if not name:
            return None
        return name^
