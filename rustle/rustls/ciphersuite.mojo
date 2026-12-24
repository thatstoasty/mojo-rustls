"""Cipher suites."""
from rustle.rustls.api import rustls
from rustle.rustls.slice import rustls_str
from rustle.rustls.types import RUSTLS_LINK_STATIC
from rustle.rustls.version import rustls_tls_version
from std.ffi import external_call


struct rustls_supported_ciphersuite(Movable):
    """A cipher suite supported by rustls."""

    pass


def rustls_supported_ciphersuite_get_suite(
    supported_ciphersuite: ImmPointer[rustls_supported_ciphersuite, _]
) -> UInt16:
    """Return a 16-bit unsigned integer corresponding to this cipher suite's assignment
    in the [IANA TLS Cipher Suites registry].

    The bytes from the assignment are interpreted in network order.

    [IANA TLS Cipher Suites registry]: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4

    Args:
        supported_ciphersuite: The `rustls_supported_ciphersuite` to use.

    Returns:
        The IANA number of the cipher suite.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_supported_ciphersuite_get_suite", UInt16](supported_ciphersuite)
    else:
        return rustls()._rustls_supported_ciphersuite_get_suite(supported_ciphersuite)


def rustls_supported_ciphersuite_get_name(
    supported_ciphersuite: ImmPointer[rustls_supported_ciphersuite, _]
) -> rustls_str:
    """Returns the name of the ciphersuite as a `rustls_str`.

    If the provided ciphersuite is invalid, the `rustls_str` will contain the
    empty string. The lifetime of the `rustls_str` is the lifetime of the program,
    it does not need to be freed.

    Args:
        supported_ciphersuite: The `rustls_supported_ciphersuite` to use.

    Returns:
        The name of the cipher suite.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_supported_ciphersuite_get_name", rustls_str](supported_ciphersuite)
    else:
        return rustls()._rustls_supported_ciphersuite_get_name(supported_ciphersuite)


def rustls_supported_ciphersuite_protocol_version(
    supported_ciphersuite: ImmPointer[rustls_supported_ciphersuite, _]
) -> rustls_tls_version:
    """Returns the `rustls_tls_version` of the ciphersuite.

    See also `RUSTLS_ALL_VERSIONS`.

    Args:
        supported_ciphersuite: The `rustls_supported_ciphersuite` to use.

    Returns:
        The `RUSTLS_TLS_VERSION_*` value.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_supported_ciphersuite_protocol_version", rustls_tls_version](supported_ciphersuite)
    else:
        return rustls()._rustls_supported_ciphersuite_protocol_version(supported_ciphersuite)
