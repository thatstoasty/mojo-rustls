"""TLS over a socket or any other transport."""
from rustle.acceptor import Acceptor, ClientHello
from rustle.client import ClientConfig
from rustle.connection import ClientConnection, Connection, ServerConnection
from rustle.error import RustleError, RustlsError
from rustle.result import RustlsResult
from rustle.server import ServerConfig
from rustle.tcp import TcpStream
from rustle.transport import Transport


struct TlsStream[C: Connection, T: Transport](Movable):
    """A TLS connection over a transport, for either side. Reads and writes block if the transport's do.

    If a transport with a timeout runs out of time, the error's `is_timeout()` is true and the stream still
    works. Try a `read`, `handshake` or `flush` again. After a `write`, call `handshake` and `flush` instead of writing
    again: the data is already queued, unless a buffer limit was set on `conn`.

    Destroying a stream closes the transport without telling the peer that the data is complete.
    Call `close` to do that.

    Parameters:
        C: The connection's type: `ClientConnection` or `ServerConnection`.
        T: The transport's type.
    """

    var conn: Self.C
    """The TLS connection, which has details such as the protocol version and the peer's certificates."""
    var transport: Self.T
    """The transport."""

    def __init__(out self, var conn: Self.C, var transport: Self.T):
        """Runs a connection over a transport. The handshake happens on first use, or with `handshake`.

        Args:
            conn: The connection.
            transport: The transport, already connected to the peer.
        """
        self.conn = conn^
        self.transport = transport^

    def flush(mut self) raises RustleError:
        """Sends all pending TLS data.

        Raises:
            RustleError: If writing to the transport fails.
        """
        while self.conn.wants_write():
            if self.conn.write_tls(self.transport) == 0:
                raise RustlsError(RustlsResult.IO)

    def _receive(mut self) raises RustleError -> Int:
        """Reads TLS data once and processes it.

        Returns:
            The number of bytes read, or 0 at the end of the stream.

        Raises:
            RustleError: If reading fails, or if the data is invalid or the certificate rejected.
        """
        var n = self.conn.read_tls(self.transport)
        try:
            self.conn.process_new_packets()
        except e:
            # Tell the peer why, but report the original error even if that fails.
            try:
                self.flush()
            except:
                pass
            raise e^
        return n

    def handshake(mut self) raises RustleError:
        """Completes the handshake, if it is not complete yet.

        Reading and writing do this too. Calling it separately tells a failure to connect apart from later errors.

        Raises:
            RustleError: If the peer's certificate is rejected, or if the handshake fails for another reason.
        """
        if not self.conn.is_handshaking():
            return
        while self.conn.is_handshaking():
            self.flush()
            if self._receive() == 0 and self.conn.is_handshaking():
                raise RustlsError(RustlsResult.UNEXPECTED_EOF)
        self.flush()

    def read(mut self, buf: MutSpan[UInt8, _]) raises RustleError -> Int:
        """Reads some data, waiting until there is any.

        Args:
            buf: The buffer to store it in.

        Returns:
            The number of bytes read, or 0 if the peer closed the connection cleanly or `buf` is empty.

        Raises:
            RustleError: If reading fails. The code is `UNEXPECTED_EOF` if the stream ended without the peer closing
                the connection, which some programs do, but which can also mean that an attacker cut it short.
        """
        if len(buf) == 0:
            return 0
        self.handshake()
        while True:
            if case .some(n) = self.conn.read(buf):
                return n
            # Processing can produce replies, such as to a request for new keys. They are only sent once all the
            # data is read, since sending fails if the peer is already gone.
            self.flush()
            _ = self._receive()

    def read_to_end(mut self) raises RustleError -> List[UInt8]:
        """Reads until the peer closes the connection.

        Returns:
            The data.

        Raises:
            RustleError: If reading fails. See `read`. The data read until then is lost.
        """
        var data = List[UInt8]()
        var buf = List[UInt8](length=16384, fill=0)
        while True:
            var n = self.read(buf)
            if n == 0:
                return data^
            data.extend(Span(buf)[:n])

    def write(mut self, data: ImmSpan[UInt8, _]) raises RustleError:
        """Sends all of the data.

        Args:
            data: The data to send.

        Raises:
            RustleError: If the handshake or sending fails.
        """
        var sent = 0
        while sent < len(data):
            # Queue the data first, so that after a timeout it is always queued. rustls holds it back until the
            # handshake is complete.
            sent += self.conn.write(data[sent:])
            self.handshake()
            self.flush()

    def write(mut self, data: String) raises RustleError:
        """Sends all of a string.

        Args:
            data: The string to send.

        Raises:
            RustleError: If the handshake or sending fails.
        """
        self.write(data.as_bytes())

    def close(deinit self) raises RustleError:
        """Tells the peer that all data was sent, then closes the transport.

        Read everything the peer sends first. If a TCP socket is closed with unread data, the system resets the
        connection, and the peer can lose data that it has not read yet.

        Raises:
            RustleError: If the message cannot be sent.
        """
        self.conn.send_close_notify()
        while self.conn.wants_write():
            if self.conn.write_tls(self.transport) == 0:
                raise RustlsError(RustlsResult.IO)


def connect(
    config: ClientConfig, host: String, port: UInt16 = 443
) raises RustleError -> TlsStream[ClientConnection, TcpStream]:
    """Connects to a server over TCP and completes the TLS handshake.

    To set a timeout first, create the `TcpStream` and `TlsStream` separately.

    Args:
        config: The settings to use.
        host: The host name or IP address, which the server's certificate must be for.
        port: The port.

    Returns:
        The connected stream.

    Raises:
        RustleError: If the server cannot be reached, its certificate is rejected, or the handshake fails.
    """
    # Checks the name before connecting.
    var conn = ClientConnection(config, host)
    var stream = TlsStream(conn^, TcpStream(host, port))
    stream.handshake()
    return stream^


struct IncomingStream[T: Transport](Movable):
    """A client that has connected to a server, before the server chose a config for it.

    Use this to choose a certificate by host name, or other settings by what the client offers. If the config does
    not depend on the client, use a `TlsStream` with a `ServerConnection` instead.

    Parameters:
        T: The transport's type.
    """

    var transport: Self.T
    """The transport."""
    var _acceptor: Acceptor
    """Holds the client's first message."""

    def __init__(out self, var transport: Self.T):
        """Prepares to read a client's first message.

        Args:
            transport: The transport, already connected to the client.
        """
        self.transport = transport^
        self._acceptor = Acceptor()

    def hello(mut self) raises RustleError -> ClientHello:
        """Reads the client's first message, or returns it again.

        After a timeout, this can be called again.

        Returns:
            What the client asks for.

        Raises:
            RustleError: If reading fails, or if the client does not speak TLS.
        """
        while True:
            var hello: Optional[ClientHello]
            try:
                hello = self._acceptor.accept()
            except e:
                self._send_alert()
                raise e^
            if hello:
                return hello.take()
            if self._acceptor.read_tls(self.transport) == 0:
                raise RustlsError(RustlsResult.UNEXPECTED_EOF)

    def accept(deinit self, config: ServerConfig) raises RustleError -> TlsStream[ServerConnection, Self.T]:
        """Continues with a config, and completes the handshake.

        Args:
            config: The settings to use for this client.

        Returns:
            The connected stream.

        Raises:
            RustleError: If the handshake fails.
        """
        _ = self.hello()
        var conn: ServerConnection
        try:
            conn = self._acceptor.into_connection(config)
        except e:
            self._send_alert()
            raise e^
        var stream = TlsStream(conn^, self.transport^)
        stream.handshake()
        return stream^

    def _send_alert(mut self):
        """Tells the client why it was turned away, if that is still possible."""
        try:
            self._acceptor.write_alert(self.transport)
        except:
            pass
