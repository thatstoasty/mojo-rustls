"""Certificates with their private keys, for proving an identity to the peer."""
from rustle.crypto_provider import CryptoProvider
from rustle.error import RustlsError, raise_if_error
from rustle.rustls.certificate import (
    rustls_certified_key,
    rustls_certified_key_build_with_signing_key,
    rustls_certified_key_free,
    rustls_certified_key_keys_match,
    rustls_signing_key,
)
from rustle.rustls.crypto_provider import rustls_crypto_provider_load_key
from rustle.rustls.types import ImmExternalPointer, MutExternalPointer
from std.ffi import c_size_t


struct CertifiedKey(Movable):
    """A certificate chain and the private key of its first certificate."""

    var _handle: ImmExternalPointer[rustls_certified_key]
    """The underlying certified key."""

    def __init__(
        out self, provider: CryptoProvider, *, cert_chain_pem: ImmSpan[UInt8, _], private_key_pem: ImmSpan[UInt8, _]
    ) raises RustlsError:
        """Loads a certificate chain and private key.

        Args:
            provider: The crypto provider to use.
            cert_chain_pem: The PEM-encoded certificates, starting with the one the key belongs to.
            private_key_pem: The PEM-encoded private key, in PKCS#1, PKCS#8 or SEC1 format.

        Raises:
            RustlsError: If the certificates or the key cannot be parsed.
        """
        var signing_key = Optional[MutExternalPointer[rustls_signing_key]](None)
        raise_if_error(
            rustls_crypto_provider_load_key(
                provider._handle, private_key_pem.unsafe_ptr(), c_size_t(len(private_key_pem)), Pointer(to=signing_key)
            )
        )
        var key = Optional[ImmExternalPointer[rustls_certified_key]](None)
        # Takes ownership of the signing key, even if it fails.
        raise_if_error(
            rustls_certified_key_build_with_signing_key(
                cert_chain_pem.unsafe_ptr(), c_size_t(len(cert_chain_pem)), signing_key.value(), Pointer(to=key)
            )
        )
        self._handle = key.value()

    def __deinit__(deinit self):
        """Releases the certified key."""
        rustls_certified_key_free(self._handle)

    def check_keys_match(self) raises RustlsError:
        """Checks that the private key belongs to the first certificate.

        Raises:
            RustlsError: If it does not, or if the crypto provider cannot tell.
        """
        raise_if_error(rustls_certified_key_keys_match(self._handle))
