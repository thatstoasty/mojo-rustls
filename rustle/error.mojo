"""Error handling."""
from rustle.result import RustlsResult
from rustle.rustls.result import rustls_error
from rustle.rustls.types import FunctionUnavailableError
from std.ffi import ErrNo, c_char, c_int, c_size_t


def _describe(code: RustlsResult) -> String:
    """Returns rustls's description of a result code.

    Args:
        code: The result code.

    Returns:
        The description.
    """
    var buf = List[c_char](length=512, fill=0)
    var n: c_size_t = 0
    rustls_error(code.value, buf.unsafe_ptr(), c_size_t(len(buf)), Pointer(to=n))
    return String(StringSpan(unsafe_from_utf8=Span(unsafe_ptr=buf.unsafe_ptr().unsafe_bitcast[UInt8](), length=Int(n))))


def raise_if_error(code: RustlsResult) raises RustlsError:
    """Raises if a rustls call failed.

    Args:
        code: The result code the call returned.

    Raises:
        RustlsError: If the code is not `RustlsResult.OK`.
    """
    if code != RustlsResult.OK:
        raise RustlsError(code)


@fieldwise_init
struct RustlsError(Copyable, Writable):
    """An error reported by rustls, such as a rejected certificate or a protocol violation."""

    var code: RustlsResult
    """The result code."""

    def message(self) -> String:
        """Returns rustls's description of the error.

        Returns:
            The description.
        """
        return _describe(self.code)

    def write_to(self, mut writer: Some[Writer]):
        """Writes the code and its description.

        Args:
            writer: The writer to write to.
        """
        writer.write("[", self.code, "] ", self.message())


@fieldwise_init
struct IoError(Copyable, Writable):
    """An error from the operating system while reading or writing TLS data."""

    var errno: c_int
    """The `errno` value."""

    def is_timeout(self) -> Bool:
        """Reports whether the operation ran out of time, or would block on a non-blocking transport.

        The connection is still usable, so the operation can be tried again.

        Returns:
            True if `errno` is `EAGAIN`, which is the same as `EWOULDBLOCK`.
        """
        return self.errno == ErrNo.EAGAIN.value

    def write_to(self, mut writer: Some[Writer]):
        """Writes the system's description of the error and its number.

        Args:
            writer: The writer to write to.
        """
        writer.write(ErrNo(self.errno), " (errno ", self.errno, ")")


@fieldwise_init
struct LookupError(Copyable, Writable):
    """A host name could not be resolved to an address."""

    var host: String
    """The name that was looked up."""
    var message: String
    """Why the lookup failed."""

    def write_to(self, mut writer: Some[Writer]):
        """Writes a description of the error.

        Args:
            writer: The writer to write to.
        """
        writer.write("could not resolve ", repr(self.host), ": ", self.message)


union RustleError(Copyable, Writable):
    """Any error from this package.

    Functions that can fail in only one way raise that error's own type. Each of those converts to
    `RustleError` implicitly, so a function that raises `RustleError` can propagate any of them.
    """

    case rustls(RustlsError)
    """rustls reported an error."""

    case io(IoError)
    """Reading from or writing to the network failed."""

    case lookup(LookupError)
    """The host name could not be resolved."""

    case function_unavailable(FunctionUnavailableError)
    """The loaded librustls lacks a function."""

    @implicit
    def __init__(out self, var error: RustlsError):
        """Wraps a `RustlsError`.

        Args:
            error: The error to wrap.
        """
        self = Self.rustls(error^)

    @implicit
    def __init__(out self, var error: IoError):
        """Wraps an `IoError`.

        Args:
            error: The error to wrap.
        """
        self = Self.io(error^)

    @implicit
    def __init__(out self, var error: LookupError):
        """Wraps a `LookupError`.

        Args:
            error: The error to wrap.
        """
        self = Self.lookup(error^)

    @implicit
    def __init__(out self, var error: FunctionUnavailableError):
        """Wraps a `FunctionUnavailableError`.

        Args:
            error: The error to wrap.
        """
        self = Self.function_unavailable(error^)

    def code(self) -> Optional[RustlsResult]:
        """Returns the rustls result code behind this error, if there is one.

        Returns:
            The code, or `None` if the error did not come from rustls.
        """
        match self:
            case .rustls(e):
                return e.code
            case _:
                return None

    def is_timeout(self) -> Bool:
        """Reports whether this is an I/O timeout. See `IoError.is_timeout`.

        Returns:
            True if it is.
        """
        match self:
            case .io(e):
                return e.is_timeout()
            case _:
                return False

    def write_to(self, mut writer: Some[Writer]):
        """Writes the wrapped error.

        Args:
            writer: The writer to write to.
        """
        match self:
            case .rustls(e):
                e.write_to(writer)
            case .io(e):
                e.write_to(writer)
            case .lookup(e):
                e.write_to(writer)
            case .function_unavailable(e):
                e.write_to(writer)
