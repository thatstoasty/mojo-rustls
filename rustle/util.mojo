"""Conversions between rustls-ffi's borrowed views and Mojo values."""
from rustle.error import RustlsError
from rustle.result import RustlsResult
from rustle.rustls.slice import rustls_slice_bytes, rustls_str
from rustle.version import TlsVersion
from std.ffi import c_size_t


def _to_string(s: rustls_str) -> String:
    """Copies a `rustls_str`, which rustls guarantees is UTF-8.

    Args:
        s: The string. Its data must still be valid.

    Returns:
        The copy, empty if `s` is null.
    """
    guard case .some(data) = s.data else:
        return ""
    return String(StringSpan(unsafe_from_utf8=Span(unsafe_ptr=data.unsafe_bitcast[UInt8](), length=Int(s.len))))


def _to_bytes(s: rustls_slice_bytes) -> List[UInt8]:
    """Copies a `rustls_slice_bytes`.

    Args:
        s: The slice. Its data must still be valid.

    Returns:
        The copy, empty if `s` is null.
    """
    guard case .some(data) = s.data else:
        return []
    return List[UInt8](Span(unsafe_ptr=data, length=Int(s.len)))


def _alpn_slices(protocols: List[String]) raises RustlsError -> List[rustls_slice_bytes]:
    """Converts protocol names to the form that rustls takes.

    Args:
        protocols: The names. They must outlive the result, which points into them.

    Returns:
        The slices.

    Raises:
        RustlsError: If a name is empty or longer than 255 bytes. rustls does not check this, and would send a
            malformed message.
    """
    var slices = List[rustls_slice_bytes](capacity=len(protocols))
    for ref protocol in protocols:
        if not 1 <= protocol.byte_length() <= 255:
            raise RustlsError(RustlsResult.INVALID_PARAMETER)
        slices.append(
            rustls_slice_bytes(
                protocol.unsafe_ptr().unsafe_origin_cast[ImmUntrackedOrigin](), c_size_t(protocol.byte_length())
            )
        )
    return slices^


def _version_numbers(versions: List[TlsVersion]) raises RustlsError -> List[UInt16]:
    """Converts protocol versions to the form that rustls takes.

    Args:
        versions: The versions.

    Returns:
        The version numbers.

    Raises:
        RustlsError: If there are none. rustls accepts that, but no connection could succeed.
    """
    if len(versions) == 0:
        raise RustlsError(RustlsResult.INVALID_PARAMETER)
    return [v.value for v in versions]
