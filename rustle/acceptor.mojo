"""Choosing a server's config after seeing what the client asks for.

Most programs want `IncomingStream`, in `rustle.stream`, which runs an `Acceptor` over a socket.
"""
from rustle.connection import ServerConnection
from rustle.error import IoError, RustlsError, raise_if_error
from rustle.result import RustlsResult
from rustle.rustls.acceptor import (
    rustls_accepted,
    rustls_accepted_alert,
    rustls_accepted_alert_free,
    rustls_accepted_alert_write_tls,
    rustls_accepted_alpn,
    rustls_accepted_cipher_suite,
    rustls_accepted_free,
    rustls_accepted_into_connection,
    rustls_accepted_server_name,
    rustls_accepted_signature_scheme,
    rustls_acceptor,
    rustls_acceptor_accept,
    rustls_acceptor_free,
    rustls_acceptor_new,
    rustls_acceptor_read_tls,
)
from rustle.rustls.connection import rustls_connection
from rustle.rustls.types import MutExternalPointer
from rustle.server import ServerConfig
from rustle.transport import Transport, _read_callback, _write_callback
from rustle.util import _to_bytes, _to_string
from std.ffi import c_size_t


struct ClientHello(Copyable):
    """What a client asks for in its first message. None of it is verified."""

    var server_name: Optional[String]
    """The host name the client wants to reach (SNI), if it sent one."""
    var alpn_protocols: List[String]
    """The application protocols the client offers, most preferred first."""
    var signature_schemes: List[UInt16]
    """The IANA numbers of the signature schemes the client supports, which tell RSA from ECDSA support."""
    var cipher_suites: List[UInt16]
    """The IANA numbers of the cipher suites the client supports."""

    def __init__(out self, accepted: MutExternalPointer[rustls_accepted]):
        """Copies the details of a client's first message.

        Args:
            accepted: The message.
        """
        var name = _to_string(rustls_accepted_server_name(accepted))
        self.server_name = Optional(name^) if name else None
        self.alpn_protocols = []
        self.signature_schemes = []
        self.cipher_suites = []
        # Each list ends at the first empty or zero entry.
        while True:
            var protocol = _to_bytes(rustls_accepted_alpn(accepted, c_size_t(len(self.alpn_protocols))))
            if not protocol:
                break
            self.alpn_protocols.append(String(from_utf8_lossy=protocol))
        while True:
            var scheme = rustls_accepted_signature_scheme(accepted, c_size_t(len(self.signature_schemes)))
            if scheme == 0:
                break
            self.signature_schemes.append(scheme)
        while True:
            var suite = rustls_accepted_cipher_suite(accepted, c_size_t(len(self.cipher_suites)))
            if suite == 0:
                break
            self.cipher_suites.append(suite)


struct Acceptor(Movable):
    """Reads a client's first message, before there is a config or a connection.

    Call `read_tls` and then `accept` until it returns a `ClientHello`. Choose a config by it and call
    `into_connection`. If either of those fails, `write_alert` tells the client why.
    """

    var _handle: MutExternalPointer[rustls_acceptor]
    """The underlying acceptor."""
    var _accepted: Optional[MutExternalPointer[rustls_accepted]]
    """The client's first message, once it is complete."""
    var _alert: Optional[MutExternalPointer[rustls_accepted_alert]]
    """What to tell the client after an error."""

    def __init__(out self):
        """Creates an acceptor for one client."""
        # rustls only returns null here if it panics.
        self._handle = rustls_acceptor_new().value()
        self._accepted = None
        self._alert = None

    def __deinit__(deinit self):
        """Releases the acceptor."""
        rustls_acceptor_free(self._handle)
        if case .some(accepted) = self._accepted:
            rustls_accepted_free(accepted)
        if case .some(alert) = self._alert:
            rustls_accepted_alert_free(alert)

    def read_tls[T: Transport](mut self, mut transport: T) raises IoError -> Int:
        """Reads TLS data from the client. Call `accept` afterwards.

        Parameters:
            T: The transport's type.

        Args:
            transport: The transport to read from. It is read at most once.

        Returns:
            The number of bytes read, or 0 at the end of the stream.

        Raises:
            IoError: If the transport fails.
        """
        var n: c_size_t = 0
        var errno = rustls_acceptor_read_tls(
            self._handle, _read_callback[T], Pointer(to=transport).unsafe_bitcast[NoneType](), Pointer(to=n)
        )
        if errno != 0:
            raise IoError(errno)
        return Int(n)

    def accept(mut self) raises RustlsError -> Optional[ClientHello]:
        """Processes the TLS data that `read_tls` received.

        Returns:
            What the client asks for, or `None` if its first message is not complete yet.

        Raises:
            RustlsError: If the data is not a valid first message.
        """
        if not self._accepted:
            var result = RustlsResult(
                rustls_acceptor_accept(self._handle, Pointer(to=self._accepted), Pointer(to=self._alert))
            )
            if result == RustlsResult.ACCEPTOR_NOT_READY:
                return None
            raise_if_error(result)
        return ClientHello(self._accepted.value())

    def into_connection(mut self, config: ServerConfig) raises RustlsError -> ServerConnection:
        """Continues the handshake with a config. Call this once, after `accept` returned a `ClientHello`.

        Args:
            config: The settings to use.

        Returns:
            The connection.

        Raises:
            RustlsError: If the client and the config have no protocol version or cipher suite in common, or if there
                is no first message to continue from.
        """
        guard case .some(accepted) = self._accepted else:
            raise RustlsError(RustlsResult.ACCEPTOR_NOT_READY)
        var conn = Optional[MutExternalPointer[rustls_connection]](None)
        var result = rustls_accepted_into_connection(
            accepted, config._handle, Pointer(to=conn), Pointer(to=self._alert)
        )
        # The message is used up, even if this failed.
        rustls_accepted_free(accepted)
        self._accepted = None
        raise_if_error(result)
        return ServerConnection(unsafe_handle=conn.value())

    def write_alert[T: Transport](mut self, mut transport: T) raises IoError:
        """Tells the client why it was turned away, after `accept` or `into_connection` failed.

        This does nothing if there was no error to tell the client about.

        Parameters:
            T: The transport's type.

        Args:
            transport: The transport to write to.

        Raises:
            IoError: If the transport fails.
        """
        guard case .some(alert) = self._alert else:
            return
        while True:
            var n: c_size_t = 0
            var errno = rustls_accepted_alert_write_tls(
                alert, _write_callback[T], Pointer(to=transport).unsafe_bitcast[NoneType](), Pointer(to=n)
            )
            if errno != 0:
                raise IoError(errno)
            if n == 0:
                return
