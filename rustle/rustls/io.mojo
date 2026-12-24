"""I/O callbacks."""
from rustle.rustls.types import ImmExternalPointer, MutExternalPointer
from std.ffi import c_int, c_size_t


comptime rustls_io_result = c_int
"""A return value for a function that may return either success (0) or a
non-zero value representing an error.

The values should match socket error numbers for your operating system --
for example, the integers for `ETIMEDOUT`, `EAGAIN`, or similar.
"""


@fieldwise_init
struct rustls_iovec(ImplicitlyCopyable, RegisterPassable):
    """An alias for `struct iovec` from uio.h (on Unix) or `WSABUF` on Windows.

    On Unix, cast `const rustls_iovec *` to `const struct iovec *`. On Windows,
    cast it to `const WSABUF *`; `LPWSABUF` is an alias for the non-const pointer
    `WSABUF *`.

    See [`std::io::IoSlice`] for details on interoperability with platform-specific
    vectored IO.

    [`std::io::IoSlice`]: https://doc.rust-lang.org/std/io/struct.IoSlice.html

    `rustls.h` leaves this type opaque. The fields here are those of the Unix `struct iovec`.
    """

    var iov_base: Optional[MutExternalPointer[NoneType]]
    """The start of the buffer."""
    var iov_len: c_size_t
    """The size of the buffer, in bytes."""


comptime rustls_read_callback = def(
    Optional[MutExternalPointer[NoneType]], MutExternalPointer[UInt8], c_size_t, MutExternalPointer[c_size_t]
) abi("C") thin -> rustls_io_result
"""A callback for `rustls_connection_read_tls`.

An implementation of this callback should attempt to read up to `n` bytes from the
network, storing them in `buf`. If any bytes were stored, the implementation should
set `out_n` to the number of bytes stored and return 0.

If there was an error, the implementation should return a nonzero `rustls_io_result`,
which will be passed through to the caller.

On POSIX systems, returning `errno` is convenient.

On other systems, any appropriate error code works.

It's best to make one read attempt to the network per call. Additional reads will
be triggered by subsequent calls to one of the `_read_tls` methods.

`userdata` is the value passed to the function invoking this callback. In most cases that
should point to a struct containing, at a minimum, a file descriptor.

The `buf` and `out_n` pointers are borrowed and should not be retained across calls.
"""


comptime rustls_write_callback = def(
    Optional[MutExternalPointer[NoneType]], ImmExternalPointer[UInt8], c_size_t, MutExternalPointer[c_size_t]
) abi("C") thin -> rustls_io_result
"""A callback for `rustls_connection_write_tls` or `rustls_accepted_alert_write_tls`.

An implementation of this callback should attempt to write the `n` bytes in `buf`
to the network.

If any bytes were written, the implementation should set `out_n` to the number of
bytes written and return 0.

If there was an error, the implementation should return a nonzero `rustls_io_result`,
which will be passed through to the caller.

On POSIX systems, returning `errno` is convenient.

On other systems, any appropriate error code works.

It's best to make one write attempt to the network per call. Additional writes will
be triggered by subsequent calls to `rustls_connection_write_tls`.

`userdata` is the value passed to the function invoking this callback. In most cases that
should point to a struct containing, at a minimum, a file descriptor.

The `buf` and `out_n` pointers are borrowed and should not be retained across calls.
"""


comptime rustls_write_vectored_callback = def(
    Optional[MutExternalPointer[NoneType]], ImmExternalPointer[rustls_iovec], c_size_t, MutExternalPointer[c_size_t]
) abi("C") thin -> rustls_io_result
"""A callback for `rustls_connection_write_tls_vectored`.

An implementation of this callback should attempt to write the bytes in
the given `count` iovecs to the network.

If any bytes were written, the implementation should set `out_n` to the number of
bytes written and return 0.

If there was an error, the implementation should return a nonzero `rustls_io_result`,
which will be passed through to the caller.

On POSIX systems, returning `errno` is convenient.

On other systems, any appropriate error code works.

It's best to make one write attempt to the network per call. Additional writes will
be triggered by subsequent calls to one of the `_write_tls` methods.

`userdata` is the value passed to the function invoking this callback. In most cases that
should point to a struct containing, at a minimum, a file descriptor.

The `iov` and `out_n` pointers are borrowed and should not be retained across calls.
"""
