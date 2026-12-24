"""Client configuration."""
from rustle.certified_key import CertifiedKey
from rustle.crypto_provider import CryptoProvider
from rustle.error import RustleError, RustlsError, raise_if_error
from rustle.rustls.certificate import rustls_certified_key
from rustle.rustls.client import (
    rustls_client_config,
    rustls_client_config_builder,
    rustls_client_config_builder_build,
    rustls_client_config_builder_dangerous_set_certificate_verifier,
    rustls_client_config_builder_free,
    rustls_client_config_builder_new_custom,
    rustls_client_config_builder_set_alpn_protocols,
    rustls_client_config_builder_set_certified_key,
    rustls_client_config_builder_set_enable_sni,
    rustls_client_config_builder_set_key_log_file,
    rustls_client_config_builder_set_server_verifier,
    rustls_client_config_fips,
    rustls_client_config_free,
)
from rustle.rustls.types import ImmExternalPointer, MutExternalPointer
from rustle.util import _alpn_slices, _version_numbers
from rustle.verifier import ServerCertVerifier, VerifyFn, _verify_callback
from rustle.version import TlsVersion
from std.ffi import c_size_t


struct ClientConfig(Movable):
    """The settings that client connections share. Build one with `ClientConfigBuilder`.

    Creating a config is slow next to creating a connection, and a config remembers sessions so that
    later connections to the same server can resume them. Create one and use it for every connection.
    """

    var _handle: ImmExternalPointer[rustls_client_config]
    """The underlying config."""

    def __init__(out self) raises RustleError:
        """Creates a config with the default settings.

        It uses the default crypto provider, supports TLS 1.2 and 1.3, and trusts the certificates that
        the operating system trusts.

        Raises:
            RustleError: If the config cannot be built, e.g. because the platform's trust store cannot be used.
        """
        var provider = CryptoProvider()
        var builder = ClientConfigBuilder(provider)
        builder.set_server_verifier(ServerCertVerifier.platform(provider))
        self = builder^.build()

    def __init__(out self, *, unsafe_handle: ImmExternalPointer[rustls_client_config]):
        """Takes ownership of a config.

        Args:
            unsafe_handle: The config. Nothing else may free it.
        """
        self._handle = unsafe_handle

    def __deinit__(deinit self):
        """Releases the config. Connections that use it keep working."""
        rustls_client_config_free(self._handle)

    def is_fips(self) -> Bool:
        """Reports whether connections made with this config are FIPS compatible.

        Returns:
            True if they are.
        """
        return rustls_client_config_fips(self._handle)


struct ClientConfigBuilder(Movable):
    """Builds a `ClientConfig`.

    There is no default for how to verify servers, so `build` fails unless `set_server_verifier` or
    `dangerous_set_verify_fn` was called.
    """

    var _handle: MutExternalPointer[rustls_client_config_builder]
    """The underlying builder."""

    def __init__(
        out self,
        provider: CryptoProvider,
        versions: List[TlsVersion] = [TlsVersion.TLS_1_3, TlsVersion.TLS_1_2],
    ) raises RustlsError:
        """Creates a builder.

        Args:
            provider: The crypto provider to use.
            versions: The protocol versions to allow.

        Raises:
            RustlsError: If `versions` is empty, or if the provider has no cipher suite for the versions.
        """
        var values = _version_numbers(versions)
        var builder = Optional[MutExternalPointer[rustls_client_config_builder]](None)
        raise_if_error(
            rustls_client_config_builder_new_custom(
                provider._handle, values.unsafe_ptr(), c_size_t(len(values)), Pointer(to=builder)
            )
        )
        self._handle = builder.value()

    def __deinit__(deinit self):
        """Releases the builder."""
        rustls_client_config_builder_free(self._handle)

    def set_server_verifier(mut self, verifier: ServerCertVerifier):
        """Sets how to verify the server's certificate.

        Args:
            verifier: The verifier to use.
        """
        rustls_client_config_builder_set_server_verifier(self._handle, verifier._handle)

    def dangerous_set_verify_fn[verify: VerifyFn](mut self) raises RustlsError:
        """Verifies the server's certificate with a function instead of a `ServerCertVerifier`.

        The function replaces every check of the certificate: who issued it, which names it is for and
        whether it has expired. A mistake in it lets attackers read and change the connection's data.

        Parameters:
            verify: The function that decides whether to accept a certificate.

        Raises:
            RustlsError: If rustls rejects the setting.
        """
        raise_if_error(
            rustls_client_config_builder_dangerous_set_certificate_verifier(self._handle, _verify_callback[verify])
        )

    def set_alpn_protocols(mut self, protocols: List[String]) raises RustlsError:
        """Sets the application protocols to offer to the server, e.g. `h2` and `http/1.1`.

        Args:
            protocols: The protocol names, most preferred first. Each must be 1 to 255 bytes long.

        Raises:
            RustlsError: If a name is empty or too long.
        """
        var slices = _alpn_slices(protocols)
        # The slices point into `protocols`, which outlives this call. rustls copies them.
        raise_if_error(
            rustls_client_config_builder_set_alpn_protocols(self._handle, slices.unsafe_ptr(), c_size_t(len(slices)))
        )

    def set_certified_key(mut self, key: CertifiedKey) raises RustlsError:
        """Sets the certificate to present to servers that ask the client for one.

        Args:
            key: The certificate and its private key.

        Raises:
            RustlsError: If rustls rejects the key.
        """
        var keys: List[ImmExternalPointer[rustls_certified_key]] = [key._handle]
        raise_if_error(rustls_client_config_builder_set_certified_key(self._handle, keys.unsafe_ptr(), 1))

    def set_enable_sni(mut self, enable: Bool):
        """Sets whether to send the server's name in the clear when connecting. It is on by default.

        Servers that host several names need it to choose a certificate.

        Args:
            enable: Whether to send the name.
        """
        rustls_client_config_builder_set_enable_sni(self._handle, enable)

    def set_key_log_file(mut self) raises RustlsError:
        """Logs each connection's secrets to the file named by the `SSLKEYLOGFILE` environment variable.

        Tools such as Wireshark use the file to decrypt captured traffic. Anyone who has it can too, so
        only use this for debugging.

        Raises:
            RustlsError: If rustls rejects the setting.
        """
        raise_if_error(rustls_client_config_builder_set_key_log_file(self._handle))

    def build(deinit self) raises RustlsError -> ClientConfig:
        """Builds the config.

        Returns:
            The config.

        Raises:
            RustlsError: If the config cannot be built. The code is `NO_SERVER_CERT_VERIFIER` if no way to verify
                servers was set.
        """
        var config = Optional[ImmExternalPointer[rustls_client_config]](None)
        # Takes ownership of the builder, even if it fails.
        raise_if_error(rustls_client_config_builder_build(self._handle, Pointer(to=config)))
        return ClientConfig(unsafe_handle=config.value())
