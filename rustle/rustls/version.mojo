"""Library and TLS versions."""
from rustle.rustls.api import rustls
from rustle.rustls.slice import rustls_str
from rustle.rustls.types import RUSTLS_LINK_STATIC
from std.ffi import c_uint, external_call


comptime rustls_tls_version = c_uint
"""Definitions of known TLS protocol versions."""


comptime RUSTLS_TLS_VERSION_UNKNOWN: rustls_tls_version = 0
"""TLS Protocol Version: Unknown."""
comptime RUSTLS_TLS_VERSION_SSLV2: rustls_tls_version = 512
"""TLS Protocol Version: SSL 2.0."""
comptime RUSTLS_TLS_VERSION_SSLV3: rustls_tls_version = 768
"""TLS Protocol Version: SSL 3.0."""
comptime RUSTLS_TLS_VERSION_TLSV1_0: rustls_tls_version = 769
"""TLS Protocol Version: TLS 1.0."""
comptime RUSTLS_TLS_VERSION_TLSV1_1: rustls_tls_version = 770
"""TLS Protocol Version: TLS 1.1."""
comptime RUSTLS_TLS_VERSION_TLSV1_2: rustls_tls_version = 771
"""TLS Protocol Version: TLS 1.2."""
comptime RUSTLS_TLS_VERSION_TLSV1_3: rustls_tls_version = 772
"""TLS Protocol Version: TLS 1.3."""


comptime RUSTLS_VERSION_MAJOR: c_uint = 0
"""The major version of rustls-ffi these bindings were written against."""
comptime RUSTLS_VERSION_MINOR: c_uint = 15
"""The minor version of rustls-ffi these bindings were written against."""
comptime RUSTLS_VERSION_PATCH: c_uint = 8
"""The patch version of rustls-ffi these bindings were written against."""
comptime RUSTLS_VERSION_NUMBER: c_uint = (RUSTLS_VERSION_MAJOR << 24) | (RUSTLS_VERSION_MINOR << 16) | (
    RUSTLS_VERSION_PATCH << 8
)
"""The version of rustls-ffi these bindings were written against, with 8 bits for each part.

The 8 least significant bits are left empty for future additions, for example pre-release versions.
"""


# C exports these arrays as data symbols, which `external_call` cannot read, so their values are repeated here.
# `test/test_ffi.mojo` checks them against the library.
comptime RUSTLS_ALL_VERSIONS: Array[UInt16, 2] = [
    UInt16(RUSTLS_TLS_VERSION_TLSV1_3),
    UInt16(RUSTLS_TLS_VERSION_TLSV1_2),
]
"""Rustls' list of supported protocol versions."""
comptime RUSTLS_DEFAULT_VERSIONS: Array[UInt16, 2] = [
    UInt16(RUSTLS_TLS_VERSION_TLSV1_3),
    UInt16(RUSTLS_TLS_VERSION_TLSV1_2),
]
"""Rustls' default list of protocol versions."""


def rustls_version() -> rustls_str:
    """Returns a static string containing the rustls-ffi version as well as the
    rustls version. The string is alive for the lifetime of the program and does
    not need to be freed.

    Returns:
        The version string.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_version", rustls_str]()
    else:
        return rustls()._rustls_version()
