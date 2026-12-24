"""Crypto providers: the cryptography that TLS connections use."""
from rustle.error import RustlsError, raise_if_error
from rustle.rustls.ciphersuite import (
    rustls_supported_ciphersuite_get_name,
    rustls_supported_ciphersuite_get_suite,
    rustls_supported_ciphersuite_protocol_version,
)
from rustle.rustls.crypto_provider import (
    rustls_aws_lc_rs_crypto_provider,
    rustls_crypto_provider,
    rustls_crypto_provider_ciphersuites_get,
    rustls_crypto_provider_ciphersuites_len,
    rustls_crypto_provider_fips,
    rustls_crypto_provider_free,
    rustls_crypto_provider_random,
)
from rustle.rustls.types import FunctionUnavailableError, ImmExternalPointer
from rustle.util import _to_string
from rustle.version import TlsVersion
from std.ffi import c_size_t


@fieldwise_init
struct CipherSuite(Copyable, Writable):
    """A cipher suite that a crypto provider supports."""

    var id: UInt16
    """The number IANA assigned to the cipher suite."""
    var name: String
    """The name, e.g. `TLS13_AES_256_GCM_SHA384`."""
    var version: TlsVersion
    """The protocol version the cipher suite belongs to."""


struct CryptoProvider(Movable):
    """The cryptography that configs, verifiers and keys use.

    Configs and verifiers keep their own reference, so a provider can be destroyed after they are built.
    """

    var _handle: ImmExternalPointer[rustls_crypto_provider]
    """The underlying provider."""

    def __init__(out self) raises FunctionUnavailableError:
        """Creates the default provider, which uses the aws-lc-rs library.

        Raises:
            FunctionUnavailableError: If the loaded librustls was built without aws-lc-rs.
        """
        guard case .some(handle) = rustls_aws_lc_rs_crypto_provider() else:
            raise FunctionUnavailableError("rustls_aws_lc_rs_crypto_provider")
        self._handle = handle

    def __deinit__(deinit self):
        """Releases the provider."""
        rustls_crypto_provider_free(self._handle)

    def cipher_suites(self) -> List[CipherSuite]:
        """Lists the supported cipher suites.

        Returns:
            The cipher suites, in the provider's order of preference.
        """
        var suites = List[CipherSuite]()
        for i in range(Int(rustls_crypto_provider_ciphersuites_len(self._handle))):
            if case .some(suite) = rustls_crypto_provider_ciphersuites_get(self._handle, c_size_t(i)):
                suites.append(
                    CipherSuite(
                        id=rustls_supported_ciphersuite_get_suite(suite),
                        name=_to_string(rustls_supported_ciphersuite_get_name(suite)),
                        version=TlsVersion(UInt16(rustls_supported_ciphersuite_protocol_version(suite))),
                    )
                )
        return suites^

    def fill_random(self, buf: MutSpan[UInt8, _]) raises RustlsError:
        """Fills a buffer with cryptographically secure random bytes.

        Args:
            buf: The buffer to fill.

        Raises:
            RustlsError: If the random number generator fails.
        """
        raise_if_error(rustls_crypto_provider_random(self._handle, buf.unsafe_ptr(), c_size_t(len(buf))))

    def is_fips(self) -> Bool:
        """Reports whether the provider is FIPS compatible.

        Returns:
            True if it is.
        """
        return rustls_crypto_provider_fips(self._handle)
