"""Server configuration."""
from rustle.certified_key import CertifiedKey
from rustle.crypto_provider import CryptoProvider
from rustle.error import RustlsError, raise_if_error
from rustle.result import RustlsResult
from rustle.rustls.certificate import rustls_certified_key
from rustle.rustls.server import (
    rustls_server_config,
    rustls_server_config_builder,
    rustls_server_config_builder_build,
    rustls_server_config_builder_free,
    rustls_server_config_builder_new_custom,
    rustls_server_config_builder_set_alpn_protocols,
    rustls_server_config_builder_set_certified_keys,
    rustls_server_config_builder_set_client_verifier,
    rustls_server_config_builder_set_ignore_client_order,
    rustls_server_config_builder_set_key_log_file,
    rustls_server_config_builder_set_send_tls13_tickets,
    rustls_server_config_fips,
    rustls_server_config_free,
)
from rustle.rustls.types import ImmExternalPointer, MutExternalPointer
from rustle.util import _alpn_slices, _version_numbers
from rustle.verifier import ClientCertVerifier
from rustle.version import TlsVersion
from std.ffi import c_size_t


struct ServerConfig(Movable):
    """The settings that server connections share. Build one with `ServerConfigBuilder`.

    A config remembers sessions so that returning clients can resume them. Create one and use it for every
    connection.
    """

    var _handle: ImmExternalPointer[rustls_server_config]
    """The underlying config."""

    def __init__(out self, key: CertifiedKey, provider: CryptoProvider) raises RustlsError:
        """Creates a config with the default settings.

        It supports TLS 1.2 and 1.3, and does not ask clients for a certificate.

        Args:
            key: The server's certificate and its private key.
            provider: The crypto provider to use.

        Raises:
            RustlsError: If the config cannot be built.
        """
        var builder = ServerConfigBuilder(provider)
        builder.set_certified_keys(key)
        self = builder^.build()

    def __init__(out self, *, unsafe_handle: ImmExternalPointer[rustls_server_config]):
        """Takes ownership of a config.

        Args:
            unsafe_handle: The config. Nothing else may free it.
        """
        self._handle = unsafe_handle

    def __deinit__(deinit self):
        """Releases the config. Connections that use it keep working."""
        rustls_server_config_free(self._handle)

    def is_fips(self) -> Bool:
        """Reports whether connections made with this config are FIPS compatible.

        Returns:
            True if they are.
        """
        return rustls_server_config_fips(self._handle)


struct ServerConfigBuilder(Movable):
    """Builds a `ServerConfig`. `build` fails unless `set_certified_keys` was called."""

    var _handle: MutExternalPointer[rustls_server_config_builder]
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
        var builder = Optional[MutExternalPointer[rustls_server_config_builder]](None)
        raise_if_error(
            rustls_server_config_builder_new_custom(
                provider._handle, values.unsafe_ptr(), c_size_t(len(values)), Pointer(to=builder)
            )
        )
        self._handle = builder.value()

    def __deinit__(deinit self):
        """Releases the builder."""
        rustls_server_config_builder_free(self._handle)

    def set_certified_keys(mut self, *keys: CertifiedKey) raises RustlsError:
        """Sets the server's certificates.

        Each connection uses the first one that the client supports. To offer both kinds of key, pass the ECDSA one
        before the RSA one. This does not choose by host name: use an `Acceptor` or `IncomingStream` for that.

        Args:
            keys: The certificates with their private keys.

        Raises:
            RustlsError: If there are no keys, or if rustls rejects them.
        """
        if len(keys) == 0:
            raise RustlsError(RustlsResult.INVALID_PARAMETER)
        var handles = List[ImmExternalPointer[rustls_certified_key]](capacity=len(keys))
        for ref key in keys:
            handles.append(key._handle)
        raise_if_error(
            rustls_server_config_builder_set_certified_keys(self._handle, handles.unsafe_ptr(), c_size_t(len(handles)))
        )

    def set_client_verifier(mut self, verifier: ClientCertVerifier):
        """Asks clients for a certificate, and sets how to verify it.

        Args:
            verifier: The verifier to use.
        """
        rustls_server_config_builder_set_client_verifier(self._handle, verifier._handle)

    def set_alpn_protocols(mut self, protocols: List[String]) raises RustlsError:
        """Sets the application protocols that the server supports, e.g. `h2` and `http/1.1`.

        The handshake fails if the client offers protocols and none of them is in the list.

        Args:
            protocols: The protocol names, most preferred first. Each must be 1 to 255 bytes long.

        Raises:
            RustlsError: If a name is empty or too long.
        """
        var slices = _alpn_slices(protocols)
        # The slices point into `protocols`, which outlives this call. rustls copies them.
        raise_if_error(
            rustls_server_config_builder_set_alpn_protocols(self._handle, slices.unsafe_ptr(), c_size_t(len(slices)))
        )

    def set_ignore_client_order(mut self, ignore: Bool) raises RustlsError:
        """Sets whether the server's order of cipher suites decides, instead of the client's.

        Args:
            ignore: Whether to ignore the client's order.

        Raises:
            RustlsError: If rustls rejects the setting.
        """
        raise_if_error(rustls_server_config_builder_set_ignore_client_order(self._handle, ignore))

    def set_session_tickets(mut self, count: Int) raises RustlsError:
        """Sets how many TLS 1.3 session tickets each client gets. A client can resume one session with each.

        Args:
            count: The number of tickets, or 0 to turn off resumption for TLS 1.3.

        Raises:
            RustlsError: If `count` is negative.
        """
        if count < 0:
            raise RustlsError(RustlsResult.INVALID_PARAMETER)
        raise_if_error(rustls_server_config_builder_set_send_tls13_tickets(self._handle, c_size_t(count)))

    def set_key_log_file(mut self) raises RustlsError:
        """Logs each connection's secrets to the file named by the `SSLKEYLOGFILE` environment variable.

        Tools such as Wireshark use the file to decrypt captured traffic. Anyone who has it can too, so
        only use this for debugging.

        Raises:
            RustlsError: If rustls rejects the setting.
        """
        raise_if_error(rustls_server_config_builder_set_key_log_file(self._handle))

    def build(deinit self) raises RustlsError -> ServerConfig:
        """Builds the config.

        Returns:
            The config.

        Raises:
            RustlsError: If the config cannot be built, e.g. because no certificate was set.
        """
        var config = Optional[ImmExternalPointer[rustls_server_config]](None)
        # Takes ownership of the builder, even if it fails.
        raise_if_error(rustls_server_config_builder_build(self._handle, Pointer(to=config)))
        return ServerConfig(unsafe_handle=config.value())
