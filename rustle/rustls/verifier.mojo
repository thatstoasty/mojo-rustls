"""Certificate verifiers."""
from rustle.rustls.api import rustls
from rustle.rustls.crypto_provider import rustls_crypto_provider
from rustle.rustls.result import rustls_result
from rustle.rustls.root_cert_store import rustls_root_cert_store
from rustle.rustls.slice import rustls_slice_bytes, rustls_slice_slice_bytes, rustls_str
from rustle.rustls.types import RUSTLS_LINK_STATIC, FunctionUnavailableError, ImmExternalPointer, MutExternalPointer
from std.ffi import c_size_t, external_call


comptime rustls_verify_server_cert_user_data = Optional[MutExternalPointer[NoneType]]
"""User-provided input to a custom certificate verifier callback.

See `rustls_client_config_builder_dangerous_set_certificate_verifier()`.
"""


struct rustls_client_cert_verifier(Movable):
    """A built client certificate verifier that can be provided to a `rustls_server_config_builder`
    with `rustls_server_config_builder_set_client_verifier`.
    """

    pass


struct rustls_server_cert_verifier(Movable):
    """A built server certificate verifier that can be provided to a `rustls_client_config_builder`
    with `rustls_client_config_builder_set_server_verifier`.
    """

    pass


struct rustls_web_pki_client_cert_verifier_builder(Movable):
    """A client certificate verifier being constructed.

    A builder can be modified by, e.g. `rustls_web_pki_client_cert_verifier_builder_add_crl`.

    Once you're done configuring settings, call `rustls_web_pki_client_cert_verifier_builder_build`
    to turn it into a `rustls_client_cert_verifier`.

    This object is not safe for concurrent mutation.

    See also the rustls documentation for [`ClientCertVerifierBuilder`].

    [`ClientCertVerifierBuilder`]: https://docs.rs/rustls/latest/rustls/server/struct.ClientCertVerifierBuilder.html
    """

    pass


struct rustls_web_pki_server_cert_verifier_builder(Movable):
    """A server certificate verifier being constructed.

    A builder can be modified by, e.g. `rustls_web_pki_server_cert_verifier_builder_add_crl`.

    Once you're done configuring settings, call `rustls_web_pki_server_cert_verifier_builder_build`
    to turn it into a `rustls_server_cert_verifier`. This object is not safe for concurrent mutation.

    See also the rustls documentation for [`ServerCertVerifierBuilder`].

    [`ServerCertVerifierBuilder`]: https://docs.rs/rustls/latest/rustls/client/struct.ServerCertVerifierBuilder.html
    """

    pass


@fieldwise_init
struct rustls_verify_server_cert_params(Copyable):
    """Input to a custom certificate verifier callback.

    See `rustls_client_config_builder_dangerous_set_certificate_verifier()`.

    server_name can contain a hostname, an IPv4 address in textual form, or an
    IPv6 address in textual form.
    """

    var end_entity_cert_der: rustls_slice_bytes
    """The DER-encoded end-entity certificate."""
    var intermediate_certs_der: Optional[ImmExternalPointer[rustls_slice_slice_bytes]]
    """The DER-encoded intermediate certificates."""
    var server_name: rustls_str
    """The name of the server."""
    var ocsp_response: rustls_slice_bytes
    """The stapled OCSP response, or an empty slice."""


comptime rustls_verify_server_cert_callback = def(
    rustls_verify_server_cert_user_data, ImmExternalPointer[rustls_verify_server_cert_params]
) abi("C") thin -> UInt32
"""A callback that is invoked to verify a server certificate.

`userdata` is the value set with `rustls_connection_set_userdata`. `params` and all data
referenced by its fields are borrowed and valid only for the duration of the callback.

See `rustls_client_config_builder_dangerous_set_certificate_verifier` for return values and
thread-safety requirements.
"""


def rustls_client_cert_verifier_free(verifier: MutPointer[rustls_client_cert_verifier, _]):
    """Free a `rustls_client_cert_verifier` previously returned from
    `rustls_web_pki_client_cert_verifier_builder_build`. Calling with NULL is fine.
    Must not be called twice with the same value.

    Args:
        verifier: The `rustls_client_cert_verifier` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_client_cert_verifier_free", NoneType](verifier)
    else:
        rustls()._rustls_client_cert_verifier_free(verifier)


def rustls_web_pki_client_cert_verifier_builder_new(
    store: ImmPointer[rustls_root_cert_store, _]
) raises FunctionUnavailableError -> Optional[MutExternalPointer[rustls_web_pki_client_cert_verifier_builder]]:
    """Create a `rustls_web_pki_client_cert_verifier_builder` using the process-wide default
    cryptography provider.

    Caller owns the memory and may eventually call `rustls_web_pki_client_cert_verifier_builder_free`
    to free it, whether or not `rustls_web_pki_client_cert_verifier_builder_build` was called.

    Without further modification the builder will produce a client certificate verifier that
    will require a client to present a client certificate that chains to one of the trust anchors
    in the provided `rustls_root_cert_store`. The root cert store must not be empty.

    Revocation checking will not be performed unless
    `rustls_web_pki_client_cert_verifier_builder_add_crl` is used to add certificate revocation
    lists (CRLs) to the builder. If CRLs are added, revocation checking will be performed
    for the entire certificate chain unless
    `rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation` is used. Unknown
    revocation status for certificates considered for revocation status will be treated as
    an error unless `rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status` is
    used.

    Unauthenticated clients will not be permitted unless
    `rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated` is used.

    This does not take ownership of `store`. The builder retains its own
    reference, so the caller may free its root certificate store pointer after
    this function returns.

    Deprecated: use `rustls_web_pki_client_cert_verifier_builder_new_with_provider()`.

    Args:
        store: The `rustls_root_cert_store` to use.

    Returns:
        A pointer to the `rustls_web_pki_client_cert_verifier_builder`, or `None` if there is none.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_web_pki_client_cert_verifier_builder_new`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_web_pki_client_cert_verifier_builder_new",
            Optional[MutExternalPointer[rustls_web_pki_client_cert_verifier_builder]],
        ](store)
    else:
        guard case .some(func) = rustls()._rustls_web_pki_client_cert_verifier_builder_new else:
            raise FunctionUnavailableError("rustls_web_pki_client_cert_verifier_builder_new")
        return func(store)


def rustls_web_pki_client_cert_verifier_builder_new_with_provider(
    provider: ImmPointer[rustls_crypto_provider, _], store: ImmPointer[rustls_root_cert_store, _]
) -> Optional[MutExternalPointer[rustls_web_pki_client_cert_verifier_builder]]:
    """Create a `rustls_web_pki_client_cert_verifier_builder` using the specified
    cryptography provider.

    Caller owns the memory and may eventually call
    `rustls_web_pki_client_cert_verifier_builder_free` to free it, whether or
    not `rustls_web_pki_client_cert_verifier_builder_build` was called.

    Without further modification the builder will produce a client certificate verifier that
    will require a client to present a client certificate that chains to one of the trust anchors
    in the provided `rustls_root_cert_store`. The root cert store must not be empty.

    Revocation checking will not be performed unless
    `rustls_web_pki_client_cert_verifier_builder_add_crl` is used to add certificate revocation
    lists (CRLs) to the builder. If CRLs are added, revocation checking will be performed
    for the entire certificate chain unless
    `rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation` is used. Unknown
    revocation status for certificates considered for revocation status will be treated as
    an error unless `rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status` is
    used.

    Unauthenticated clients will not be permitted unless
    `rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated` is used.

    This does not take ownership of `provider` or `store`. The builder retains
    its own references, so the caller may free both input pointers after this
    function returns.

    Args:
        provider: The `rustls_crypto_provider` to use.
        store: The `rustls_root_cert_store` to use.

    Returns:
        A pointer to the `rustls_web_pki_client_cert_verifier_builder`, or `None` if there is none.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_web_pki_client_cert_verifier_builder_new_with_provider",
            Optional[MutExternalPointer[rustls_web_pki_client_cert_verifier_builder]],
        ](provider, store)
    else:
        return rustls()._rustls_web_pki_client_cert_verifier_builder_new_with_provider(provider, store)


def rustls_web_pki_client_cert_verifier_builder_add_crl(
    builder: MutPointer[rustls_web_pki_client_cert_verifier_builder, _],
    crl_pem: ImmPointer[UInt8, _],
    crl_pem_len: c_size_t,
) -> rustls_result:
    """Add one or more certificate revocation lists (CRLs) to the client certificate verifier
    builder by reading the CRL content from the provided buffer of PEM encoded content.

    By default revocation checking will be performed on the entire certificate chain. To only
    check the revocation status of the end entity certificate, use
    `rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation`.

    This function returns an error if the provided buffer is not valid PEM encoded content.

    It copies the parsed CRLs and does not retain `crl_pem`.

    Args:
        builder: The `rustls_web_pki_client_cert_verifier_builder` to use.
        crl_pem: The PEM-encoded certificate revocation lists.
        crl_pem_len: The length of `crl_pem`, in bytes.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_client_cert_verifier_builder_add_crl", rustls_result](
            builder, crl_pem, crl_pem_len
        )
    else:
        return rustls()._rustls_web_pki_client_cert_verifier_builder_add_crl(builder, crl_pem, crl_pem_len)


def rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation(
    builder: MutPointer[rustls_web_pki_client_cert_verifier_builder, _]
) -> rustls_result:
    """When CRLs are provided with `rustls_web_pki_client_cert_verifier_builder_add_crl`, only
    check the revocation status of end entity certificates, ignoring any intermediate certificates
    in the chain.

    Args:
        builder: The `rustls_web_pki_client_cert_verifier_builder` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation", rustls_result](
            builder
        )
    else:
        return rustls()._rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation(builder)


def rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status(
    builder: MutPointer[rustls_web_pki_client_cert_verifier_builder, _]
) -> rustls_result:
    """When CRLs are provided with `rustls_web_pki_client_cert_verifier_builder_add_crl`, and it
    isn't possible to determine the revocation status of a considered certificate, do not treat
    it as an error condition.

    Overrides the default behavior where unknown revocation status is considered an error.

    Args:
        builder: The `rustls_web_pki_client_cert_verifier_builder` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status", rustls_result](
            builder
        )
    else:
        return rustls()._rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status(builder)


def rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated(
    builder: MutPointer[rustls_web_pki_client_cert_verifier_builder, _]
) -> rustls_result:
    """Allow unauthenticated anonymous clients in addition to those that present a client
    certificate that chains to one of the verifier's configured trust anchors.

    Args:
        builder: The `rustls_web_pki_client_cert_verifier_builder` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated", rustls_result](
            builder
        )
    else:
        return rustls()._rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated(builder)


def rustls_web_pki_client_cert_verifier_clear_root_hint_subjects(
    builder: MutPointer[rustls_web_pki_client_cert_verifier_builder, _]
) -> rustls_result:
    """Clear the list of trust anchor hint subjects.

    By default, the client cert verifier will use the subjects provided by the root cert
    store configured for client authentication. Calling this function will remove these
    hint subjects, indicating the client should make a free choice of which certificate
    to send.

    Args:
        builder: The `rustls_web_pki_client_cert_verifier_builder` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_client_cert_verifier_clear_root_hint_subjects", rustls_result](builder)
    else:
        return rustls()._rustls_web_pki_client_cert_verifier_clear_root_hint_subjects(builder)


def rustls_web_pki_client_cert_verifier_add_root_hint_subjects(
    builder: MutPointer[rustls_web_pki_client_cert_verifier_builder, _], store: ImmPointer[rustls_root_cert_store, _]
) -> rustls_result:
    """Add additional distinguished names to the list of trust anchor hint subjects.

    By default, the client cert verifier will use the subjects provided by the root cert
    store configured for client authentication. Calling this function will add to these
    existing hint subjects. Calling this function with an empty `store` will have no
    effect, use `rustls_web_pki_client_cert_verifier_clear_root_hint_subjects` to clear
    the subject hints.

    Args:
        builder: The `rustls_web_pki_client_cert_verifier_builder` to use.
        store: The `rustls_root_cert_store` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_client_cert_verifier_add_root_hint_subjects", rustls_result](
            builder, store
        )
    else:
        return rustls()._rustls_web_pki_client_cert_verifier_add_root_hint_subjects(builder, store)


def rustls_web_pki_client_cert_verifier_builder_build(
    builder: MutPointer[rustls_web_pki_client_cert_verifier_builder, _],
    verifier_out: MutPointer[Optional[MutExternalPointer[rustls_client_cert_verifier]], _],
) -> rustls_result:
    """Create a new client certificate verifier from the builder.

    The builder is consumed and cannot be used again, but must still be freed.

    On `RUSTLS_RESULT_OK`, `verifier_out` receives a verifier owned by the caller. It can be
    used in several `rustls_server_config` instances and must be freed with
    `rustls_client_cert_verifier_free` when no longer needed. On error, `verifier_out` is
    unchanged.

    Args:
        builder: The `rustls_web_pki_client_cert_verifier_builder` to use.
        verifier_out: OUT: The built verifier.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_client_cert_verifier_builder_build", rustls_result](builder, verifier_out)
    else:
        return rustls()._rustls_web_pki_client_cert_verifier_builder_build(builder, verifier_out)


def rustls_web_pki_client_cert_verifier_builder_free(
    builder: MutPointer[rustls_web_pki_client_cert_verifier_builder, _]
):
    """Free a `rustls_web_pki_client_cert_verifier_builder`.

    Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        builder: The `rustls_web_pki_client_cert_verifier_builder` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_web_pki_client_cert_verifier_builder_free", NoneType](builder)
    else:
        rustls()._rustls_web_pki_client_cert_verifier_builder_free(builder)


def rustls_web_pki_server_cert_verifier_builder_new(
    store: ImmPointer[rustls_root_cert_store, _]
) raises FunctionUnavailableError -> Optional[MutExternalPointer[rustls_web_pki_server_cert_verifier_builder]]:
    """Create a `rustls_web_pki_server_cert_verifier_builder` using the process-wide default
    crypto provider.

    Caller owns the memory and may free it with `rustls_web_pki_server_cert_verifier_builder_free`,
    regardless of whether `rustls_web_pki_server_cert_verifier_builder_build` was called.

    Without further modification the builder will produce a server certificate verifier that
    will require a server to present a certificate that chains to one of the trust anchors
    in the provided `rustls_root_cert_store`. The root cert store must not be empty.

    Revocation checking will not be performed unless
    `rustls_web_pki_server_cert_verifier_builder_add_crl` is used to add certificate revocation
    lists (CRLs) to the builder.  If CRLs are added, revocation checking will be performed
    for the entire certificate chain unless
    `rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation` is used. Unknown
    revocation status for certificates considered for revocation status will be treated as
    an error unless `rustls_web_pki_server_cert_verifier_allow_unknown_revocation_status` is
    used.

    This does not take ownership of `store`. The builder retains its own
    reference, so the caller may free its root certificate store pointer after
    this function returns.

    Deprecated: use `rustls_web_pki_server_cert_verifier_builder_new_with_provider()`.

    Args:
        store: The `rustls_root_cert_store` to use.

    Returns:
        A pointer to the `rustls_web_pki_server_cert_verifier_builder`, or `None` if there is none.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_web_pki_server_cert_verifier_builder_new`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_web_pki_server_cert_verifier_builder_new",
            Optional[MutExternalPointer[rustls_web_pki_server_cert_verifier_builder]],
        ](store)
    else:
        guard case .some(func) = rustls()._rustls_web_pki_server_cert_verifier_builder_new else:
            raise FunctionUnavailableError("rustls_web_pki_server_cert_verifier_builder_new")
        return func(store)


def rustls_web_pki_server_cert_verifier_builder_new_with_provider(
    provider: ImmPointer[rustls_crypto_provider, _], store: ImmPointer[rustls_root_cert_store, _]
) -> Optional[MutExternalPointer[rustls_web_pki_server_cert_verifier_builder]]:
    """Create a `rustls_web_pki_server_cert_verifier_builder` using the specified
    crypto provider. Caller owns the memory and may free it with
    `rustls_web_pki_server_cert_verifier_builder_free`, regardless of whether
    `rustls_web_pki_server_cert_verifier_builder_build` was called.

    Without further modification the builder will produce a server certificate verifier that
    will require a server to present a certificate that chains to one of the trust anchors
    in the provided `rustls_root_cert_store`. The root cert store must not be empty.

    Revocation checking will not be performed unless
    `rustls_web_pki_server_cert_verifier_builder_add_crl` is used to add certificate revocation
    lists (CRLs) to the builder.  If CRLs are added, revocation checking will be performed
    for the entire certificate chain unless
    `rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation` is used. Unknown
    revocation status for certificates considered for revocation status will be treated as
    an error unless `rustls_web_pki_server_cert_verifier_allow_unknown_revocation_status` is
    used. Expired CRLs will not be treated as an error unless
    `rustls_web_pki_server_cert_verifier_enforce_revocation_expiry` is used.

    This does not take ownership of `provider` or `store`. The builder retains
    its own references, so the caller may free both input pointers after this
    function returns.

    Args:
        provider: The `rustls_crypto_provider` to use.
        store: The `rustls_root_cert_store` to use.

    Returns:
        A pointer to the `rustls_web_pki_server_cert_verifier_builder`, or `None` if there is none.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_web_pki_server_cert_verifier_builder_new_with_provider",
            Optional[MutExternalPointer[rustls_web_pki_server_cert_verifier_builder]],
        ](provider, store)
    else:
        return rustls()._rustls_web_pki_server_cert_verifier_builder_new_with_provider(provider, store)


def rustls_web_pki_server_cert_verifier_builder_add_crl(
    builder: MutPointer[rustls_web_pki_server_cert_verifier_builder, _],
    crl_pem: ImmPointer[UInt8, _],
    crl_pem_len: c_size_t,
) -> rustls_result:
    """Add one or more certificate revocation lists (CRLs) to the server certificate verifier
    builder by reading the CRL content from the provided buffer of PEM encoded content.

    By default revocation checking will be performed on the entire certificate chain. To only
    check the revocation status of the end entity certificate, use
    `rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation`.

    This function returns an error if the provided buffer is not valid PEM encoded content.

    It copies the parsed CRLs and does not retain `crl_pem`.

    Args:
        builder: The `rustls_web_pki_server_cert_verifier_builder` to use.
        crl_pem: The PEM-encoded certificate revocation lists.
        crl_pem_len: The length of `crl_pem`, in bytes.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_server_cert_verifier_builder_add_crl", rustls_result](
            builder, crl_pem, crl_pem_len
        )
    else:
        return rustls()._rustls_web_pki_server_cert_verifier_builder_add_crl(builder, crl_pem, crl_pem_len)


def rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation(
    builder: MutPointer[rustls_web_pki_server_cert_verifier_builder, _]
) -> rustls_result:
    """When CRLs are provided with `rustls_web_pki_server_cert_verifier_builder_add_crl`, only
    check the revocation status of end entity certificates, ignoring any intermediate certificates
    in the chain.

    Args:
        builder: The `rustls_web_pki_server_cert_verifier_builder` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation", rustls_result](
            builder
        )
    else:
        return rustls()._rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation(builder)


def rustls_web_pki_server_cert_verifier_allow_unknown_revocation_status(
    builder: MutPointer[rustls_web_pki_server_cert_verifier_builder, _]
) -> rustls_result:
    """When CRLs are provided with `rustls_web_pki_server_cert_verifier_builder_add_crl`, and it
    isn't possible to determine the revocation status of a considered certificate, do not treat
    it as an error condition.

    Overrides the default behavior where unknown revocation status is considered an error.

    Args:
        builder: The `rustls_web_pki_server_cert_verifier_builder` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_server_cert_verifier_allow_unknown_revocation_status", rustls_result](
            builder
        )
    else:
        return rustls()._rustls_web_pki_server_cert_verifier_allow_unknown_revocation_status(builder)


def rustls_web_pki_server_cert_verifier_enforce_revocation_expiry(
    builder: MutPointer[rustls_web_pki_server_cert_verifier_builder, _]
) -> rustls_result:
    """When CRLs are provided with `rustls_web_pki_server_cert_verifier_builder_add_crl`, and the
    CRL nextUpdate field is in the past, treat it as an error condition.

    Overrides the default behavior where CRL expiration is ignored.

    Args:
        builder: The `rustls_web_pki_server_cert_verifier_builder` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_server_cert_verifier_enforce_revocation_expiry", rustls_result](builder)
    else:
        return rustls()._rustls_web_pki_server_cert_verifier_enforce_revocation_expiry(builder)


def rustls_web_pki_server_cert_verifier_builder_build(
    builder: MutPointer[rustls_web_pki_server_cert_verifier_builder, _],
    verifier_out: MutPointer[Optional[MutExternalPointer[rustls_server_cert_verifier]], _],
) -> rustls_result:
    """Create a new server certificate verifier from the builder.

    The builder is consumed and cannot be used again, but must still be freed.

    On `RUSTLS_RESULT_OK`, `verifier_out` receives a verifier owned by the caller. It can be
    used in several `rustls_client_config` instances and must be freed with
    `rustls_server_cert_verifier_free` when no longer needed. On error, `verifier_out` is
    unchanged.

    Args:
        builder: The `rustls_web_pki_server_cert_verifier_builder` to use.
        verifier_out: OUT: The built verifier.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_web_pki_server_cert_verifier_builder_build", rustls_result](builder, verifier_out)
    else:
        return rustls()._rustls_web_pki_server_cert_verifier_builder_build(builder, verifier_out)


def rustls_web_pki_server_cert_verifier_builder_free(
    builder: MutPointer[rustls_web_pki_server_cert_verifier_builder, _]
):
    """Free a `rustls_web_pki_server_cert_verifier_builder`.

    Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        builder: The `rustls_web_pki_server_cert_verifier_builder` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_web_pki_server_cert_verifier_builder_free", NoneType](builder)
    else:
        rustls()._rustls_web_pki_server_cert_verifier_builder_free(builder)


def rustls_platform_server_cert_verifier(
    verifier_out: MutPointer[Optional[MutExternalPointer[rustls_server_cert_verifier]], _]
) raises FunctionUnavailableError -> rustls_result:
    """Create a verifier that uses the default behavior for the current platform.

    This uses [`rustls-platform-verifier`][].

    The verifier can be used in several `rustls_client_config` instances and must be freed by
    the application using `rustls_server_cert_verifier_free` when no longer needed.

    On error, `verifier_out` is unchanged.

    [`rustls-platform-verifier`]: https://github.com/rustls/rustls-platform-verifier

    Deprecated: use `rustls_platform_server_cert_verifier_try_with_provider()`.

    Args:
        verifier_out: OUT: The built verifier.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_platform_server_cert_verifier`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_platform_server_cert_verifier", rustls_result](verifier_out)
    else:
        guard case .some(func) = rustls()._rustls_platform_server_cert_verifier else:
            raise FunctionUnavailableError("rustls_platform_server_cert_verifier")
        return func(verifier_out)


def rustls_platform_server_cert_verifier_with_provider(
    provider: ImmPointer[rustls_crypto_provider, _]
) raises FunctionUnavailableError -> Optional[MutExternalPointer[rustls_server_cert_verifier]]:
    """Create a verifier that uses the default behavior for the current platform.

    This uses [`rustls-platform-verifier`][] and the specified crypto provider.

    The verifier can be used in several `rustls_client_config` instances and must be freed by
    the application using `rustls_server_cert_verifier_free` when no longer needed.

    If the initialization of `rustls-platform-verifier` fails, this function returns
    `NULL`.

    [`rustls-platform-verifier`]: https://github.com/rustls/rustls-platform-verifier

    Deprecated: prefer to use `rustls_platform_server_cert_verifier_try_with_provider()`.

    Args:
        provider: The `rustls_crypto_provider` to use.

    Returns:
        A pointer to the `rustls_server_cert_verifier`, or `None` if there is none.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_platform_server_cert_verifier_with_provider`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_platform_server_cert_verifier_with_provider",
            Optional[MutExternalPointer[rustls_server_cert_verifier]],
        ](provider)
    else:
        guard case .some(func) = rustls()._rustls_platform_server_cert_verifier_with_provider else:
            raise FunctionUnavailableError("rustls_platform_server_cert_verifier_with_provider")
        return func(provider)


def rustls_platform_server_cert_verifier_try_with_provider(
    provider: ImmPointer[rustls_crypto_provider, _],
    verifier_out: MutPointer[Optional[MutExternalPointer[rustls_server_cert_verifier]], _],
) -> rustls_result:
    """Create a verifier that uses the default behavior for the current platform.

    This uses [`rustls-platform-verifier`][] and the specified crypto provider.

    If the initialization of `rustls-platform-verifier` fails, this function returns
    an error and `NULL` is written to `verifier_out`.  Otherwise it fills in `verifier_out`
    (whose ownership is transferred to the caller) and returns `RUSTLS_RESULT_OK`.

    The verifier can be used in several `rustls_client_config` instances and must be freed by
    the application using `rustls_server_cert_verifier_free` when no longer needed.

    [`rustls-platform-verifier`]: https://github.com/rustls/rustls-platform-verifier

    Args:
        provider: The `rustls_crypto_provider` to use.
        verifier_out: OUT: The built verifier.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_platform_server_cert_verifier_try_with_provider", rustls_result](
            provider, verifier_out
        )
    else:
        return rustls()._rustls_platform_server_cert_verifier_try_with_provider(provider, verifier_out)


def rustls_server_cert_verifier_free(verifier: MutPointer[rustls_server_cert_verifier, _]):
    """Free a `rustls_server_cert_verifier` previously returned from
    `rustls_web_pki_server_cert_verifier_builder_build` or
    `rustls_platform_server_cert_verifier`.

    Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        verifier: The `rustls_server_cert_verifier` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_server_cert_verifier_free", NoneType](verifier)
    else:
        rustls()._rustls_server_cert_verifier_free(verifier)
