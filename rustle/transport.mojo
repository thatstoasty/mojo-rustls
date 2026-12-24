"""The interface between TLS connections and whatever carries their bytes."""
from rustle.error import IoError
from rustle.rustls.io import rustls_io_result
from rustle.rustls.types import ImmExternalPointer, MutExternalPointer
from std.ffi import c_size_t


trait Transport(Deinitable, Movable):
    """A two-way stream of bytes, such as a TCP socket."""

    def read(mut self, buf: MutSpan[UInt8, _]) raises IoError -> Int:
        """Reads some bytes.

        Args:
            buf: The buffer to store them in.

        Returns:
            The number of bytes read, or 0 at the end of the stream.

        Raises:
            IoError: If reading fails.
        """
        ...

    def write(mut self, data: ImmSpan[UInt8, _]) raises IoError -> Int:
        """Writes some bytes.

        Args:
            data: The bytes to write.

        Returns:
            The number of bytes written, which may be less than `len(data)`.

        Raises:
            IoError: If writing fails.
        """
        ...


def _read_callback[
    T: Transport
](
    userdata: Optional[MutExternalPointer[NoneType]],
    buf: MutExternalPointer[UInt8],
    n: c_size_t,
    out_n: MutExternalPointer[c_size_t],
) abi("C") -> rustls_io_result:
    """The C callback that reads from a `Transport`.

    Parameters:
        T: The transport's type.

    Args:
        userdata: A pointer to the transport.
        buf: The buffer to fill.
        n: The size of `buf`.
        out_n: OUT: The number of bytes read.

    Returns:
        0, or the `errno` of the `IoError` that the transport raised.
    """
    try:
        out_n[] = c_size_t(userdata.value().unsafe_bitcast[T]()[].read(Span(unsafe_ptr=buf, length=Int(n))))
        return 0
    except e:
        return e.errno


def _write_callback[
    T: Transport
](
    userdata: Optional[MutExternalPointer[NoneType]],
    buf: ImmExternalPointer[UInt8],
    n: c_size_t,
    out_n: MutExternalPointer[c_size_t],
) abi("C") -> rustls_io_result:
    """The C callback that writes to a `Transport`.

    Parameters:
        T: The transport's type.

    Args:
        userdata: A pointer to the transport.
        buf: The bytes to write.
        n: The number of bytes in `buf`.
        out_n: OUT: The number of bytes written.

    Returns:
        0, or the `errno` of the `IoError` that the transport raised.
    """
    try:
        out_n[] = c_size_t(userdata.value().unsafe_bitcast[T]()[].write(Span(unsafe_ptr=buf, length=Int(n))))
        return 0
    except e:
        return e.errno
