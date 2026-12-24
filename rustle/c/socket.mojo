"""Thin wrappers around the POSIX socket functions that `rustle.tcp` needs."""
from std.ffi import CompilationTarget, c_char, c_int, c_size_t, c_ssize_t, external_call


comptime _MACOS = CompilationTarget.is_macos()
"""Whether this is compiled for macOS rather than Linux."""
comptime AF_UNSPEC: c_int = 0
"""Any address family."""
comptime SOCK_STREAM: c_int = 1
"""A stream socket."""
comptime IPPROTO_TCP: c_int = 6
"""TCP, as a protocol and as a socket option level."""
comptime TCP_NODELAY: c_int = 1
"""Send small writes at once."""
comptime SOL_SOCKET: c_int = 0xFFFF if _MACOS else 1
"""The level of options that apply to any socket."""
comptime SO_REUSEADDR: c_int = 0x4 if _MACOS else 2
"""Allow listening on a port whose earlier connections have not fully expired."""
comptime SO_RCVTIMEO: c_int = 0x1006 if _MACOS else 20
"""How long a read may block."""
comptime SO_SNDTIMEO: c_int = 0x1005 if _MACOS else 21
"""How long a write may block."""
comptime SO_NOSIGPIPE: c_int = 0x1022
"""Fail with `EPIPE` instead of raising `SIGPIPE`. Only on macOS."""
comptime MSG_NOSIGNAL: c_int = 0 if _MACOS else 0x4000
"""Fail with `EPIPE` instead of raising `SIGPIPE`. Only on Linux."""


@fieldwise_init
struct timeval(ImplicitlyCopyable, RegisterPassable):
    """A duration."""

    var tv_sec: Int64
    """Whole seconds."""
    var tv_usec: Int64
    """Microseconds. This is 32 bits and padding on macOS, which is the same in little-endian order."""


@fieldwise_init
struct addrinfo(Copyable):
    """An address that `getaddrinfo` found, or the criteria for finding one."""

    var ai_flags: c_int
    """Flags for the lookup."""
    var ai_family: c_int
    """The address family."""
    var ai_socktype: c_int
    """The socket type."""
    var ai_protocol: c_int
    """The protocol."""
    var ai_addrlen: UInt32
    """The size of the address."""
    var _ai_addr_or_canonname: Optional[MutPointer[NoneType, MutUntrackedOrigin]]
    """The address on Linux, the canonical name on macOS."""
    var _ai_canonname_or_addr: Optional[MutPointer[NoneType, MutUntrackedOrigin]]
    """The canonical name on Linux, the address on macOS."""
    var ai_next: Optional[MutPointer[addrinfo, MutUntrackedOrigin]]
    """The next address in the list."""

    def ai_addr(self) -> Optional[MutPointer[NoneType, MutUntrackedOrigin]]:
        """Returns the address, a `struct sockaddr *`.

        Returns:
            The address.
        """
        comptime if _MACOS:
            return self._ai_canonname_or_addr
        else:
            return self._ai_addr_or_canonname


def getaddrinfo(
    node: ImmPointer[c_char, _],
    service: ImmPointer[c_char, _],
    hints: ImmPointer[addrinfo, _],
    res: MutPointer[Optional[MutPointer[addrinfo, MutUntrackedOrigin]], _],
) -> c_int:
    """Looks up the addresses of a host.

    Args:
        node: The host name or IP address.
        service: The port number or service name.
        hints: The criteria.
        res: OUT: The first address. Free it with `freeaddrinfo`.

    Returns:
        0, or an error code for `gai_strerror`.
    """
    return external_call["getaddrinfo", c_int](node, service, hints, res)


def freeaddrinfo(res: MutPointer[addrinfo, _]):
    """Frees a list from `getaddrinfo`.

    Args:
        res: The first address in the list.
    """
    external_call["freeaddrinfo", NoneType](res)


def gai_strerror(code: c_int) -> ImmPointer[c_char, ImmUntrackedOrigin]:
    """Describes an error from `getaddrinfo`.

    Args:
        code: The error code.

    Returns:
        A null-terminated description.
    """
    return external_call["gai_strerror", ImmPointer[c_char, ImmUntrackedOrigin]](code)


def socket(domain: c_int, type: c_int, protocol: c_int) -> c_int:
    """Creates a socket.

    Args:
        domain: The address family.
        type: The socket type.
        protocol: The protocol.

    Returns:
        The file descriptor, or -1 on error.
    """
    return external_call["socket", c_int](domain, type, protocol)


def connect(fd: c_int, address: ImmPointer[NoneType, _], length: UInt32) -> c_int:
    """Connects a socket.

    Args:
        fd: The socket.
        address: The `struct sockaddr` to connect to.
        length: The size of the address.

    Returns:
        0, or -1 on error.
    """
    return external_call["connect", c_int](fd, address, length)


def bind(fd: c_int, address: ImmPointer[NoneType, _], length: UInt32) -> c_int:
    """Gives a socket a local address.

    Args:
        fd: The socket.
        address: The `struct sockaddr` to use.
        length: The size of the address.

    Returns:
        0, or -1 on error.
    """
    return external_call["bind", c_int](fd, address, length)


def listen(fd: c_int, backlog: c_int) -> c_int:
    """Makes a socket accept connections.

    Args:
        fd: The socket.
        backlog: How many connections may wait to be accepted.

    Returns:
        0, or -1 on error.
    """
    return external_call["listen", c_int](fd, backlog)


def accept(fd: c_int) -> c_int:
    """Waits for a connection.

    Args:
        fd: The listening socket.

    Returns:
        The connection's file descriptor, or -1 on error.
    """
    var none = Optional[MutPointer[NoneType, MutUntrackedOrigin]](None)
    return external_call["accept", c_int](fd, none, none)


def getsockname(fd: c_int, address: MutPointer[NoneType, _], length: MutPointer[UInt32, _]) -> c_int:
    """Returns a socket's local address.

    Args:
        fd: The socket.
        address: OUT: The `struct sockaddr`.
        length: IN: The size of the buffer at `address`. OUT: The size of the address.

    Returns:
        0, or -1 on error.
    """
    return external_call["getsockname", c_int](fd, address, length)


def setsockopt[T: AnyType](fd: c_int, level: c_int, option: c_int, value: ImmPointer[T, _], length: UInt32) -> c_int:
    """Sets a socket option.

    Parameters:
        T: The type of the option's value.

    Args:
        fd: The socket.
        level: The option's level.
        option: The option.
        value: The value.
        length: The size of the value.

    Returns:
        0, or -1 on error.
    """
    return external_call["setsockopt", c_int](fd, level, option, value.unsafe_bitcast[NoneType](), length)


def recv(fd: c_int, buf: MutPointer[UInt8, _], length: c_size_t, flags: c_int) -> c_ssize_t:
    """Receives data.

    Args:
        fd: The socket.
        buf: The buffer to fill.
        length: The size of the buffer.
        flags: `MSG_*` flags.

    Returns:
        The number of bytes received, 0 at the end of the stream, or -1 on error.
    """
    return external_call["recv", c_ssize_t](fd, buf, length, flags)


def send(fd: c_int, buf: ImmPointer[UInt8, _], length: c_size_t, flags: c_int) -> c_ssize_t:
    """Sends data.

    Args:
        fd: The socket.
        buf: The data.
        length: The size of the data.
        flags: `MSG_*` flags.

    Returns:
        The number of bytes sent, or -1 on error.
    """
    return external_call["send", c_ssize_t](fd, buf, length, flags)


def close(fd: c_int) -> c_int:
    """Closes a file descriptor.

    Args:
        fd: The file descriptor.

    Returns:
        0, or -1 on error.
    """
    return external_call["close", c_int](fd)
