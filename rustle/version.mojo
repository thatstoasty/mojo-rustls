"""TLS protocol versions and the version of the rustls-ffi library."""
from rustle.rustls.version import RUSTLS_TLS_VERSION_TLSV1_2, RUSTLS_TLS_VERSION_TLSV1_3, rustls_version
from rustle.util import _to_string


@fieldwise_init
struct TlsVersion(Equatable, TrivialRegisterPassable, Writable):
    """A TLS protocol version."""

    var value: UInt16
    """The version number used by the protocol, e.g. `0x0304` for TLS 1.3."""

    comptime TLS_1_2 = Self(UInt16(RUSTLS_TLS_VERSION_TLSV1_2))
    """TLS 1.2."""
    comptime TLS_1_3 = Self(UInt16(RUSTLS_TLS_VERSION_TLSV1_3))
    """TLS 1.3."""

    def write_to(self, mut writer: Some[Writer]):
        """Writes the version's name, e.g. `TLS 1.3`.

        Args:
            writer: The writer to write to.
        """
        if self == Self.TLS_1_2:
            writer.write("TLS 1.2")
        elif self == Self.TLS_1_3:
            writer.write("TLS 1.3")
        else:
            writer.write("TLS version ", self.value)


def version() -> String:
    """Returns the version of the rustls-ffi library in use.

    Returns:
        The version of rustls-ffi, rustls and the crypto provider, e.g. `rustls-ffi/0.15.8/rustls/0.23.49/aws-lc-rs`.
    """
    return _to_string(rustls_version())
