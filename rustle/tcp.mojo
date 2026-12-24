"""Blocking TCP sockets."""
from rustle.c.socket import (
    _MACOS,
    AF_UNSPEC,
    IPPROTO_TCP,
    MSG_NOSIGNAL,
    SO_NOSIGPIPE,
    SO_RCVTIMEO,
    SO_REUSEADDR,
    SO_SNDTIMEO,
    SOCK_STREAM,
    SOL_SOCKET,
    TCP_NODELAY,
    accept,
    addrinfo,
    bind,
    close,
    connect,
    freeaddrinfo,
    gai_strerror,
    getaddrinfo,
    getsockname,
    listen,
    recv,
    send,
    setsockopt,
    socket,
    timeval,
)
from rustle.error import IoError, LookupError, RustleError
from rustle.transport import Transport
from std.ffi import ErrNo, c_int, c_size_t, get_errno
from std.sys import size_of


def _resolve(host: String, port: UInt16) raises LookupError -> MutPointer[addrinfo, MutUntrackedOrigin]:
    """Looks up the addresses of a host.

    Args:
        host: The host name or IP address.
        port: The port to put in the addresses.

    Returns:
        The first address. Free it with `freeaddrinfo`.

    Raises:
        LookupError: If the host cannot be resolved.
    """
    if "\0" in host:
        raise LookupError(host, "the name contains a null byte")
    var node = host.copy()
    var service = String(port)
    var hints = addrinfo(0, AF_UNSPEC, SOCK_STREAM, IPPROTO_TCP, 0, None, None, None)
    var addresses = Optional[MutPointer[addrinfo, MutUntrackedOrigin]](None)
    var code = getaddrinfo(
        node.as_c_string_span().ptr(), service.as_c_string_span().ptr(), Pointer(to=hints), Pointer(to=addresses)
    )
    if code != 0:
        raise LookupError(host, String(unsafe_from_utf8_ptr=gai_strerror(code)))
    # There is at least one address on success.
    return addresses.value()


def _set_option[T: ImplicitlyCopyable](fd: c_int, level: c_int, option: c_int, value: T) raises IoError:
    """Sets a socket option.

    Parameters:
        T: The type of the value.

    Args:
        fd: The socket.
        level: The option's level.
        option: The option.
        value: The value.

    Raises:
        IoError: If the option cannot be set.
    """
    if setsockopt(fd, level, option, Pointer(to=value), UInt32(size_of[T]())) != 0:
        raise IoError(get_errno().value)


struct TcpStream(Transport):
    """A TCP connection. It is closed when it is destroyed."""

    var _fd: c_int
    """The socket's file descriptor."""

    def __init__(out self, *, unsafe_fd: c_int):
        """Takes ownership of a connected socket.

        Args:
            unsafe_fd: The socket's file descriptor. Nothing else may close it.
        """
        self._fd = unsafe_fd

    def __init__(out self, host: String, port: UInt16) raises RustleError:
        """Connects to a server, trying each of the host's addresses in turn.

        Connecting is only limited by the system's own timeout, which can be over a minute.

        Args:
            host: The host name or IP address.
            port: The port.

        Raises:
            RustleError: If the host cannot be resolved, or if no address accepts the connection. That error is the one
                from the last address.
        """
        var addresses = _resolve(host, port)
        var connected: c_int = -1
        var errno = ErrNo.EHOSTUNREACH.value
        var next = Optional(addresses)
        while case .some(address) = next:
            var fd = socket(address[].ai_family, address[].ai_socktype, address[].ai_protocol)
            if fd >= 0 and connect(fd, address[].ai_addr().value(), address[].ai_addrlen) == 0:
                connected = fd
                break
            errno = get_errno().value
            if fd >= 0:
                _ = close(fd)
            next = address[].ai_next
        freeaddrinfo(addresses)
        if connected < 0:
            raise IoError(errno)

        self = Self(unsafe_fd=connected)
        self._configure()

    def __deinit__(deinit self):
        """Closes the socket."""
        _ = close(self._fd)

    def _configure(mut self) raises IoError:
        """Sets the options that TLS connections need.

        Raises:
            IoError: If an option cannot be set.
        """
        # Without this a write to a closed connection kills the process. Linux has a flag for `send` instead.
        comptime if _MACOS:
            _set_option(self._fd, SOL_SOCKET, SO_NOSIGPIPE, c_int(1))
        # TLS records are written whole, so waiting to combine them only adds delay.
        _set_option(self._fd, IPPROTO_TCP, TCP_NODELAY, c_int(1))

    def set_timeout(mut self, milliseconds: Int) raises IoError:
        """Limits how long each read and write may block.

        When the time runs out, the operation raises an `IoError` whose `is_timeout()` is true.

        Args:
            milliseconds: The limit, or 0 for none, which is the default.

        Raises:
            IoError: If the limit cannot be set.
        """
        var value = timeval(Int64(milliseconds // 1000), Int64(milliseconds % 1000 * 1000))
        _set_option(self._fd, SOL_SOCKET, SO_RCVTIMEO, value)
        _set_option(self._fd, SOL_SOCKET, SO_SNDTIMEO, value)

    def read(mut self, buf: MutSpan[UInt8, _]) raises IoError -> Int:
        """Reads some bytes, waiting until there are any.

        Args:
            buf: The buffer to store them in.

        Returns:
            The number of bytes read, or 0 if the peer closed the connection.

        Raises:
            IoError: If reading fails or times out.
        """
        while True:
            var n = recv(self._fd, buf.unsafe_ptr(), c_size_t(len(buf)), 0)
            if n >= 0:
                return Int(n)
            var errno = get_errno()
            if errno != ErrNo.EINTR:
                raise IoError(errno.value)

    def write(mut self, data: ImmSpan[UInt8, _]) raises IoError -> Int:
        """Writes some bytes.

        Args:
            data: The bytes to write.

        Returns:
            The number of bytes written, which may be less than `len(data)`.

        Raises:
            IoError: If writing fails or times out.
        """
        while True:
            var n = send(self._fd, data.unsafe_ptr(), c_size_t(len(data)), MSG_NOSIGNAL)
            if n >= 0:
                return Int(n)
            var errno = get_errno()
            if errno != ErrNo.EINTR:
                raise IoError(errno.value)


struct TcpListener(Movable):
    """A TCP socket that accepts connections. It is closed when it is destroyed."""

    var _fd: c_int
    """The socket's file descriptor."""

    def __init__(out self, host: String, port: UInt16, backlog: Int = 128) raises RustleError:
        """Starts listening.

        Args:
            host: The local address to listen on: `127.0.0.1` for this machine only, `0.0.0.0` for all IPv4 addresses.
            port: The port, or 0 to let the system choose one. See `port()`.
            backlog: How many connections may wait to be accepted.

        Raises:
            RustleError: If the address is invalid or in use.
        """
        var address = _resolve(host, port)
        self._fd = socket(address[].ai_family, address[].ai_socktype, address[].ai_protocol)
        var errno = get_errno().value
        var ok = self._fd >= 0
        if ok:
            var reuse: c_int = 1
            ok = (
                setsockopt(self._fd, SOL_SOCKET, SO_REUSEADDR, Pointer(to=reuse), UInt32(size_of[c_int]())) == 0
                and bind(self._fd, address[].ai_addr().value(), address[].ai_addrlen) == 0
                and listen(self._fd, c_int(backlog)) == 0
            )
            errno = get_errno().value
        freeaddrinfo(address)
        if not ok:
            raise IoError(errno)

    def __deinit__(deinit self):
        """Closes the socket."""
        if self._fd >= 0:
            _ = close(self._fd)

    def port(self) raises IoError -> UInt16:
        """Returns the port that the socket listens on.

        Returns:
            The port.

        Raises:
            IoError: If the system does not report it.
        """
        # Large enough for any `struct sockaddr`. Both IPv4 and IPv6 have the port in bytes 2 and 3, high byte first.
        var address = Array[UInt8, 128](fill=0)
        var length = UInt32(len(address))
        if getsockname(self._fd, address.unsafe_ptr().unsafe_bitcast[NoneType](), Pointer(to=length)) != 0:
            raise IoError(get_errno().value)
        return UInt16(address[2]) << 8 | UInt16(address[3])

    def accept(mut self) raises IoError -> TcpStream:
        """Waits for a client to connect.

        Returns:
            The connection to the client.

        Raises:
            IoError: If accepting fails, e.g. because the process has too many open files. The listener still works.
        """
        while True:
            var fd = accept(self._fd)
            if fd >= 0:
                var stream = TcpStream(unsafe_fd=fd)
                try:
                    stream._configure()
                except:
                    # macOS refuses to set options if the client has already hung up.
                    continue
                return stream^
            var errno = get_errno()
            # The client can hang up before it is accepted. That is no reason to stop serving others.
            if errno != ErrNo.EINTR and errno != ErrNo.ECONNABORTED:
                raise IoError(errno.value)
