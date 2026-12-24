"""Views of Rust strings and slices."""
from rustle.rustls.api import rustls
from rustle.rustls.types import RUSTLS_LINK_STATIC, ImmExternalPointer
from std.ffi import c_char, c_size_t, external_call


struct rustls_slice_slice_bytes(Movable):
    """A read-only view of a slice of Rust byte slices.

    This is used to pass data from rustls-ffi to callback functions provided
    by the user of the API. Because Vec and slice are not `#[repr(C)]`, we
    provide access via a pointer to an opaque struct and an accessor method
    that acts on that struct to get entries of type `rustls_slice_bytes`.
    Internally, the pointee is a `&[&[u8]]`.

    The memory exposed is available as specified by the function
    using this in its signature. For instance, when this is a parameter to a
    callback, the lifetime will usually be the duration of the callback.
    Functions that receive one of these must not call its methods beyond the
    allowed lifetime.
    """

    pass


struct rustls_slice_str(Movable):
    """A read-only view of a slice of multiple Rust `&str`'s (that is, multiple
    strings).

    Like `rustls_str`, this guarantees that each string contains
    UTF-8 and no NUL bytes. Strings are not NUL-terminated.

    This is used to pass data from rustls-ffi to callback functions provided
    by the user of the API. Because Vec and slice are not `#[repr(C)]`, we
    can't provide a straightforward `data` and `len` structure. Instead, we
    provide access via a pointer to an opaque struct and accessor methods.
    Internally, the pointee is a `&[&str]`.

    The memory exposed is available as specified by the function
    using this in its signature. For instance, when this is a parameter to a
    callback, the lifetime will usually be the duration of the callback.
    Functions that receive one of these must not call its methods beyond the
    allowed lifetime.
    """

    pass


@fieldwise_init
struct rustls_str(ImplicitlyCopyable, RegisterPassable):
    """A read-only view on a Rust `&str`.

    The contents are guaranteed to be valid UTF-8.

    As an additional guarantee on top of Rust's normal UTF-8 guarantee,
    a `rustls_str` is guaranteed not to contain internal NUL bytes. Its `data`
    and `len` fields can be passed to APIs that accept an explicit byte length.
    The `data` field is not NUL-terminated and must not be passed to functions
    that expect a C string.

    The memory exposed is available as specified by the function
    using this in its signature. For instance, when this is a parameter to a
    callback, the lifetime will usually be the duration of the callback.
    Functions that receive one of these must not dereference the data pointer
    beyond the allowed lifetime.
    """

    var data: Optional[ImmExternalPointer[c_char]]
    """The first element, or `None` if the slice is null."""
    var len: c_size_t
    """The number of elements."""


@fieldwise_init
struct rustls_slice_bytes(ImplicitlyCopyable, RegisterPassable):
    """A read-only view on a Rust byte slice.

    This is used to pass data from rustls-ffi to callback functions provided
    by the user of the API.
    `len` indicates the number of bytes that can be safely read.

    The memory exposed is available as specified by the function
    using this in its signature. For instance, when this is a parameter to a
    callback, the lifetime will usually be the duration of the callback.
    Functions that receive one of these must not dereference the data pointer
    beyond the allowed lifetime.
    """

    var data: Optional[ImmExternalPointer[UInt8]]
    """The first element, or `None` if the slice is null."""
    var len: c_size_t
    """The number of elements."""


@fieldwise_init
struct rustls_slice_u16(ImplicitlyCopyable, RegisterPassable):
    """A read-only view on a Rust slice of 16-bit integers in platform endianness.

    This is used to pass data from rustls-ffi to callback functions provided
    by the user of the API.
    `len` indicates the number of 16-bit integers that can be safely read.

    The memory exposed is available as specified by the function
    using this in its signature. For instance, when this is a parameter to a
    callback, the lifetime will usually be the duration of the callback.
    Functions that receive one of these must not dereference the data pointer
    beyond the allowed lifetime.
    """

    var data: Optional[ImmExternalPointer[UInt16]]
    """The first element, or `None` if the slice is null."""
    var len: c_size_t
    """The number of elements."""


def rustls_slice_slice_bytes_len(input: ImmPointer[rustls_slice_slice_bytes, _]) -> c_size_t:
    """Return the length of the outer slice. If the input pointer is NULL,
    returns 0.

    Args:
        input: The `rustls_slice_slice_bytes` to use.

    Returns:
        The number of slices.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_slice_slice_bytes_len", c_size_t](input)
    else:
        return rustls()._rustls_slice_slice_bytes_len(input)


def rustls_slice_slice_bytes_get(input: ImmPointer[rustls_slice_slice_bytes, _], n: c_size_t) -> rustls_slice_bytes:
    """Retrieve the nth element from the input slice of slices.

    If the input pointer is NULL, or `n` is greater than or equal to the length
    of the `rustls_slice_slice_bytes`, returns a `rustls_slice_bytes` with a NULL data pointer
    and a length of 0.

    Otherwise, the returned byte slice borrows its data from `input`. It remains valid for the
    same lifetime as `input` and must not be freed.

    Args:
        input: The `rustls_slice_slice_bytes` to use.
        n: The zero-based index to look up.

    Returns:
        The slice at `n`, or an empty slice if `n` is out of range.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_slice_slice_bytes_get", rustls_slice_bytes](input, n)
    else:
        return rustls()._rustls_slice_slice_bytes_get(input, n)


def rustls_slice_str_len(input: ImmPointer[rustls_slice_str, _]) -> c_size_t:
    """Return the length of the outer slice.

    If the input pointer is NULL, returns 0.

    Args:
        input: The `rustls_slice_str` to use.

    Returns:
        The number of strings.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_slice_str_len", c_size_t](input)
    else:
        return rustls()._rustls_slice_str_len(input)


def rustls_slice_str_get(input: ImmPointer[rustls_slice_str, _], n: c_size_t) -> rustls_str:
    """Retrieve the nth element from the input slice of `&str`s.

    If the input pointer is NULL, or `n` is greater than or equal to the length of the
    `rustls_slice_str`, returns a `rustls_str` with a NULL data pointer and a length of 0.

    Otherwise, the returned string borrows its data from `input`. It remains valid for the same
    lifetime as `input` and must not be freed.

    Args:
        input: The `rustls_slice_str` to use.
        n: The zero-based index to look up.

    Returns:
        The string at `n`, or an empty string if `n` is out of range.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_slice_str_get", rustls_str](input, n)
    else:
        return rustls()._rustls_slice_str_get(input, n)
