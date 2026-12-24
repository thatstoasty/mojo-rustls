"""Certificate verifiers: how each side of a connection decides whether to trust the other."""
from rustle.crypto_provider import CryptoProvider
from rustle.error import RustlsError, raise_if_error
from rustle.result import RustlsResult
from rustle.root_cert_store import RootCertStore
from rustle.rustls.slice import rustls_slice_slice_bytes_get, rustls_slice_slice_bytes_len
from rustle.rustls.types import ImmExternalPointer, MutExternalPointer
from rustle.rustls.verifier import (
    rustls_client_cert_verifier,
    rustls_client_cert_verifier_free,
    rustls_platform_server_cert_verifier_try_with_provider,
    rustls_server_cert_verifier,
    rustls_server_cert_verifier_free,
    rustls_verify_server_cert_params,
    rustls_verify_server_cert_user_data,
    rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status,
    rustls_web_pki_client_cert_verifier_builder,
    rustls_web_pki_client_cert_verifier_builder_add_crl,
    rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated,
    rustls_web_pki_client_cert_verifier_builder_build,
    rustls_web_pki_client_cert_verifier_builder_free,
    rustls_web_pki_client_cert_verifier_builder_new_with_provider,
    rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation,
    rustls_web_pki_server_cert_verifier_allow_unknown_revocation_status,
    rustls_web_pki_server_cert_verifier_builder,
    rustls_web_pki_server_cert_verifier_builder_add_crl,
    rustls_web_pki_server_cert_verifier_builder_build,
    rustls_web_pki_server_cert_verifier_builder_free,
    rustls_web_pki_server_cert_verifier_builder_new_with_provider,
    rustls_web_pki_server_cert_verifier_enforce_revocation_expiry,
    rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation,
)
from rustle.util import _to_bytes, _to_string
from std.ffi import c_size_t


struct ServerCertVerifier(Movable):
    """Checks the certificate that a server presents.

    A verifier can be used in several configs, which keep their own reference to it.
    """

    var _handle: MutExternalPointer[rustls_server_cert_verifier]
    """The underlying verifier."""

    def __init__(out self, *, unsafe_handle: MutExternalPointer[rustls_server_cert_verifier]):
        """Takes ownership of a verifier.

        Args:
            unsafe_handle: The verifier. Nothing else may free it.
        """
        self._handle = unsafe_handle

    def __deinit__(deinit self):
        """Releases the verifier."""
        rustls_server_cert_verifier_free(self._handle)

    @staticmethod
    def platform(provider: CryptoProvider) raises RustlsError -> Self:
        """Creates a verifier that trusts what the operating system trusts.

        Args:
            provider: The crypto provider to use.

        Returns:
            The verifier.

        Raises:
            RustlsError: If the platform's trust store cannot be used.
        """
        var verifier = Optional[MutExternalPointer[rustls_server_cert_verifier]](None)
        raise_if_error(rustls_platform_server_cert_verifier_try_with_provider(provider._handle, Pointer(to=verifier)))
        return Self(unsafe_handle=verifier.value())

    @staticmethod
    def with_roots(provider: CryptoProvider, roots: RootCertStore) raises RustlsError -> Self:
        """Creates a verifier that only trusts the given root certificates.

        Use `ServerCertVerifierBuilder` to check certificate revocation lists too.

        Args:
            provider: The crypto provider to use.
            roots: The root certificates to trust. There must be at least one.

        Returns:
            The verifier.

        Raises:
            RustlsError: If the verifier cannot be built, e.g. because `roots` is empty.
        """
        var builder = ServerCertVerifierBuilder(provider, roots)
        return builder^.build()


struct ServerCertVerifierBuilder(Movable):
    """Builds a verifier that trusts given root certificates and can check for revoked certificates."""

    var _handle: MutExternalPointer[rustls_web_pki_server_cert_verifier_builder]
    """The underlying builder."""

    def __init__(out self, provider: CryptoProvider, roots: RootCertStore):
        """Creates a builder.

        Args:
            provider: The crypto provider to use.
            roots: The root certificates to trust. There must be at least one.
        """
        # rustls only returns null for null arguments or if it panics.
        self._handle = rustls_web_pki_server_cert_verifier_builder_new_with_provider(
            provider._handle, roots._handle
        ).value()

    def __deinit__(deinit self):
        """Releases the builder."""
        rustls_web_pki_server_cert_verifier_builder_free(self._handle)

    def add_crl(mut self, pem: ImmSpan[UInt8, _]) raises RustlsError:
        """Adds certificate revocation lists, which turns on revocation checking.

        By default every certificate in the chain is checked, one with unknown status is rejected,
        and an expired list is still used.

        Args:
            pem: The PEM-encoded lists.

        Raises:
            RustlsError: If the lists cannot be parsed.
        """
        raise_if_error(
            rustls_web_pki_server_cert_verifier_builder_add_crl(self._handle, pem.unsafe_ptr(), c_size_t(len(pem)))
        )

    def only_check_end_entity_revocation(mut self) raises RustlsError:
        """Checks only the server's own certificate for revocation, not the intermediates.

        Raises:
            RustlsError: If rustls rejects the setting.
        """
        raise_if_error(rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation(self._handle))

    def allow_unknown_revocation_status(mut self) raises RustlsError:
        """Accepts certificates that no revocation list covers.

        Raises:
            RustlsError: If rustls rejects the setting.
        """
        raise_if_error(rustls_web_pki_server_cert_verifier_allow_unknown_revocation_status(self._handle))

    def enforce_revocation_expiry(mut self) raises RustlsError:
        """Rejects certificates if the revocation list that covers them has expired.

        Raises:
            RustlsError: If rustls rejects the setting.
        """
        raise_if_error(rustls_web_pki_server_cert_verifier_enforce_revocation_expiry(self._handle))

    def build(deinit self) raises RustlsError -> ServerCertVerifier:
        """Builds the verifier.

        Returns:
            The verifier.

        Raises:
            RustlsError: If the verifier cannot be built, e.g. because there are no root certificates.
        """
        var verifier = Optional[MutExternalPointer[rustls_server_cert_verifier]](None)
        var result = rustls_web_pki_server_cert_verifier_builder_build(self._handle, Pointer(to=verifier))
        rustls_web_pki_server_cert_verifier_builder_free(self._handle)
        raise_if_error(result)
        return ServerCertVerifier(unsafe_handle=verifier.value())


@fieldwise_init
struct PresentedCertificate(Copyable):
    """What a server presented, as passed to a custom verification function."""

    var server_name: String
    """The name the client is connecting to: a host name or an IP address."""
    var end_entity: List[UInt8]
    """The server's DER-encoded certificate."""
    var intermediates: List[List[UInt8]]
    """The other DER-encoded certificates the server sent."""
    var ocsp_response: List[UInt8]
    """The stapled OCSP response, or empty if there is none."""


comptime VerifyFn = def(PresentedCertificate) thin -> RustlsResult
"""A custom verification function. It returns `RustlsResult.OK` to accept the certificate, or an error such as
`RustlsResult.CERT_UNKNOWN_ISSUER` to reject it. It may be called from several threads at once."""


def _verify_callback[
    verify: VerifyFn
](userdata: rustls_verify_server_cert_user_data, params: ImmExternalPointer[rustls_verify_server_cert_params]) abi(
    "C"
) -> UInt32:
    """The C callback that runs a `VerifyFn`.

    Parameters:
        verify: The function to run.

    Args:
        userdata: Unused.
        params: What the server presented. Only valid during the call, so it is copied.

    Returns:
        The function's result.
    """
    var intermediates = List[List[UInt8]]()
    if case .some(certs) = params[].intermediate_certs_der:
        for i in range(Int(rustls_slice_slice_bytes_len(certs))):
            intermediates.append(_to_bytes(rustls_slice_slice_bytes_get(certs, c_size_t(i))))
    return verify(
        PresentedCertificate(
            server_name=_to_string(params[].server_name),
            end_entity=_to_bytes(params[].end_entity_cert_der),
            intermediates=intermediates^,
            ocsp_response=_to_bytes(params[].ocsp_response),
        )
    ).value


struct ClientCertVerifier(Movable):
    """Checks the certificates that clients present to a server.

    A verifier can be used in several configs, which keep their own reference to it.
    """

    var _handle: MutExternalPointer[rustls_client_cert_verifier]
    """The underlying verifier."""

    def __init__(out self, *, unsafe_handle: MutExternalPointer[rustls_client_cert_verifier]):
        """Takes ownership of a verifier.

        Args:
            unsafe_handle: The verifier. Nothing else may free it.
        """
        self._handle = unsafe_handle

    def __deinit__(deinit self):
        """Releases the verifier."""
        rustls_client_cert_verifier_free(self._handle)

    @staticmethod
    def with_roots(provider: CryptoProvider, roots: RootCertStore) raises RustlsError -> Self:
        """Creates a verifier that turns away clients without a certificate from the given authorities.

        Use `ClientCertVerifierBuilder` to make the certificate optional or to check certificate revocation lists.

        Args:
            provider: The crypto provider to use.
            roots: The root certificates to trust. There must be at least one.

        Returns:
            The verifier.

        Raises:
            RustlsError: If the verifier cannot be built, e.g. because `roots` is empty.
        """
        var builder = ClientCertVerifierBuilder(provider, roots)
        return builder^.build()


struct ClientCertVerifierBuilder(Movable):
    """Builds a verifier for clients' certificates, which can be optional or checked for revocation."""

    var _handle: MutExternalPointer[rustls_web_pki_client_cert_verifier_builder]
    """The underlying builder."""

    def __init__(out self, provider: CryptoProvider, roots: RootCertStore):
        """Creates a builder.

        Args:
            provider: The crypto provider to use.
            roots: The root certificates to trust. There must be at least one.
        """
        # rustls only returns null for null arguments or if it panics.
        self._handle = rustls_web_pki_client_cert_verifier_builder_new_with_provider(
            provider._handle, roots._handle
        ).value()

    def __deinit__(deinit self):
        """Releases the builder."""
        rustls_web_pki_client_cert_verifier_builder_free(self._handle)

    def allow_unauthenticated(mut self) raises RustlsError:
        """Accepts clients that present no certificate. One that is presented must still be valid.

        Use `peer_certificates()` on the connection to tell whether a client presented one.

        Raises:
            RustlsError: If rustls rejects the setting.
        """
        raise_if_error(rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated(self._handle))

    def add_crl(mut self, pem: ImmSpan[UInt8, _]) raises RustlsError:
        """Adds certificate revocation lists, which turns on revocation checking.

        By default every certificate in the chain is checked, and one with unknown status is rejected.

        Args:
            pem: The PEM-encoded lists.

        Raises:
            RustlsError: If the lists cannot be parsed.
        """
        raise_if_error(
            rustls_web_pki_client_cert_verifier_builder_add_crl(self._handle, pem.unsafe_ptr(), c_size_t(len(pem)))
        )

    def only_check_end_entity_revocation(mut self) raises RustlsError:
        """Checks only the client's own certificate for revocation, not the intermediates.

        Raises:
            RustlsError: If rustls rejects the setting.
        """
        raise_if_error(rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation(self._handle))

    def allow_unknown_revocation_status(mut self) raises RustlsError:
        """Accepts certificates that no revocation list covers.

        Raises:
            RustlsError: If rustls rejects the setting.
        """
        raise_if_error(rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status(self._handle))

    def build(deinit self) raises RustlsError -> ClientCertVerifier:
        """Builds the verifier.

        Returns:
            The verifier.

        Raises:
            RustlsError: If the verifier cannot be built, e.g. because there are no root certificates.
        """
        var verifier = Optional[MutExternalPointer[rustls_client_cert_verifier]](None)
        var result = rustls_web_pki_client_cert_verifier_builder_build(self._handle, Pointer(to=verifier))
        rustls_web_pki_client_cert_verifier_builder_free(self._handle)
        raise_if_error(result)
        return ClientCertVerifier(unsafe_handle=verifier.value())
