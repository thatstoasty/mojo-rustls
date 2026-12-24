"""Client configs and connections."""
from rustle.rustls.api import rustls
from rustle.rustls.certificate import rustls_certified_key
from rustle.rustls.connection import rustls_connection
from rustle.rustls.crypto_provider import rustls_crypto_provider, rustls_hpke
from rustle.rustls.keylog import rustls_keylog_log_callback, rustls_keylog_will_log_callback
from rustle.rustls.result import rustls_result
from rustle.rustls.slice import rustls_slice_bytes
from rustle.rustls.types import (
    RUSTLS_LINK_STATIC,
    FunctionUnavailableError,
    ImmExternalPointer,
    MutExternalPointer,
    _c_fn_ptr,
)
from rustle.rustls.verifier import rustls_server_cert_verifier, rustls_verify_server_cert_callback
from std.ffi import c_char, c_size_t, external_call


struct rustls_client_config(Movable):
    """A client config that is done being constructed and is now read-only.

    Under the hood, this object corresponds to an `Arc<ClientConfig>`.

    See also the rustls documentation for [`ClientConfig`].

    [`ClientConfig`]: https://docs.rs/rustls/latest/rustls/struct.ClientConfig.html
    """

    pass


struct rustls_client_config_builder(Movable):
    """A client config being constructed.

    A builder can be modified by, e.g. `rustls_client_config_builder_set_server_verifier`.
    Once you're done configuring settings, call `rustls_client_config_builder_build`
    to turn it into a `rustls_client_config`.

    Alternatively, if an error occurs or, you don't wish to build a config,
    call `rustls_client_config_builder_free` to free the builder directly.

    This object is not safe for concurrent mutation. Under the hood,
    it corresponds to a `Box<ClientConfig>`.

    See also the rustls documentation for [`ConfigBuilder`].

    [`ConfigBuilder`]: https://docs.rs/rustls/latest/rustls/struct.ConfigBuilder.html
    """

    pass


def rustls_client_config_builder_new() raises FunctionUnavailableError -> (
    Optional[MutExternalPointer[rustls_client_config_builder]]
):
    """Create a `rustls_client_config_builder` using the process default crypto provider.

    Caller owns the memory and must eventually call `rustls_client_config_builder_build`,
    then free the resulting `rustls_client_config`.

    Alternatively, if an error occurs or, you don't wish to build a config,
    call `rustls_client_config_builder_free` to free the builder directly.

    This uses the process default provider's values for the cipher suites and key
    exchange groups, as well as safe defaults for protocol versions.

    This starts out with no trusted roots. The caller must provide a verifier with
    `rustls_client_config_builder_set_server_verifier` or
    `rustls_client_config_builder_dangerous_set_certificate_verifier`.

    Deprecated: use `rustls_client_config_builder_new_custom()` with an explicit crypto provider.

    Returns:
        A pointer to the `rustls_client_config_builder`, or `None` if there is none.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_client_config_builder_new`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_client_config_builder_new", Optional[MutExternalPointer[rustls_client_config_builder]]
        ]()
    else:
        guard case .some(func) = rustls()._rustls_client_config_builder_new else:
            raise FunctionUnavailableError("rustls_client_config_builder_new")
        return func()


def rustls_client_config_builder_new_custom(
    provider: ImmPointer[rustls_crypto_provider, _],
    tls_versions: ImmPointer[UInt16, _],
    tls_versions_len: c_size_t,
    builder_out: MutPointer[Optional[MutExternalPointer[rustls_client_config_builder]], _],
) -> rustls_result:
    """Create a `rustls_client_config_builder` using the specified crypto provider.

    Caller owns the memory and must eventually call `rustls_client_config_builder_build`,
    then free the resulting `rustls_client_config`.

    Alternatively, if an error occurs or, you don't wish to build a config,
    call `rustls_client_config_builder_free` to free the builder directly.

    `tls_versions` sets the TLS protocol versions to use when negotiating a
    TLS session. Each value is a protocol version as defined in RFC 8446,
    sections 4.2.1 and 5.1. Some values are defined in `rustls_tls_version`
    for convenience, and the arrays
    `RUSTLS_DEFAULT_VERSIONS` or `RUSTLS_ALL_VERSIONS` can be used directly.

    `tls_versions` will only be used during the call and the application retains
    ownership. `tls_versions_len` is the number of consecutive `uint16_t`
    pointed to by `tls_versions`.

    On `RUSTLS_RESULT_OK`, `builder_out` receives a builder owned by the caller.
    It must eventually be passed to `rustls_client_config_builder_build` or freed with
    `rustls_client_config_builder_free`. On error, `builder_out` is unchanged.

    The function borrows `provider` for the duration of the call and retains its own
    reference afterward.

    Ciphersuites are configured separately via the crypto provider. See
    `rustls_crypto_provider_builder_set_cipher_suites` for more information.

    Args:
        provider: The `rustls_crypto_provider` to use.
        tls_versions: The TLS protocol versions to enable, as `RUSTLS_TLS_VERSION_*` values.
        tls_versions_len: The number of `tls_versions`.
        builder_out: OUT: The new builder.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_config_builder_new_custom", rustls_result](
            provider, tls_versions, tls_versions_len, builder_out
        )
    else:
        return rustls()._rustls_client_config_builder_new_custom(provider, tls_versions, tls_versions_len, builder_out)


def rustls_client_config_builder_dangerous_set_certificate_verifier(
    config_builder: MutPointer[rustls_client_config_builder, _], callback: rustls_verify_server_cert_callback
) -> rustls_result:
    """Set a custom server certificate verifier using the builder crypto provider.
    Returns `RUSTLS_RESULT_NO_DEFAULT_CRYPTO_PROVIDER` if no process default crypto
    provider has been set, and the builder was not constructed with an explicit
    provider choice.

    The callback must not capture any of the pointers in its
    `rustls_verify_server_cert_params`.
    If `userdata` has been set with `rustls_connection_set_userdata`, it
    will be passed to the callback. Otherwise the userdata param passed to
    the callback will be NULL.

    The callback must be safe to call on any thread at any time, including
    multiple concurrent calls. So, for instance, if the callback mutates
    userdata (or other shared state), it must use synchronization primitives
    to make such mutation safe.

    The callback receives certificate chain information as raw bytes.
    Currently this library offers no functions to parse the certificates,
    so you'll need to bring your own certificate parsing library
    if you need to parse them.

    If the custom verifier accepts the certificate, it should return
    `RUSTLS_RESULT_OK`. Otherwise, it may return any other `rustls_result` error,
    including one of the certificate-related errors.

    See also the rustls documentation for
    [`DangerousClientConfig::set_certificate_verifier`].

    [`DangerousClientConfig::set_certificate_verifier`]: https://docs.rs/rustls/latest/rustls/client/struct.DangerousClientConfig.html#method.set_certificate_verifier

    Args:
        config_builder: The `rustls_client_config_builder` to use.
        callback: The callback to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_config_builder_dangerous_set_certificate_verifier", rustls_result](
            config_builder, callback
        )
    else:
        return rustls()._rustls_client_config_builder_dangerous_set_certificate_verifier(config_builder, callback)


def rustls_client_config_builder_set_server_verifier(
    builder: MutPointer[rustls_client_config_builder, _], verifier: ImmPointer[rustls_server_cert_verifier, _]
):
    """Configure the server certificate verifier.

    For the usual case of verifying servers against a custom set of root
    certificates:

    1. Create a `rustls_root_cert_store_builder` with
       `rustls_root_cert_store_builder_new`.
    2. Add roots with `rustls_root_cert_store_builder_add_pem` or
       `rustls_root_cert_store_builder_load_roots_from_file`, then call
       `rustls_root_cert_store_builder_build`.
    3. Pass the crypto provider and store to
       `rustls_web_pki_server_cert_verifier_builder_new_with_provider`, then call
       `rustls_web_pki_server_cert_verifier_builder_build`.
    4. Pass the resulting verifier to this function.

    Alternatively, `rustls_platform_server_cert_verifier_try_with_provider` creates a verifier
    using the platform's certificate facilities and trust store.

    This function increases the reference count of `verifier` and does not
    take ownership. The caller must still free its verifier pointer with
    `rustls_server_cert_verifier_free` when it is no longer needed.

    Args:
        builder: The `rustls_client_config_builder` to use.
        verifier: The `rustls_server_cert_verifier` to use.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_client_config_builder_set_server_verifier", NoneType](builder, verifier)
    else:
        rustls()._rustls_client_config_builder_set_server_verifier(builder, verifier)


def rustls_client_config_builder_set_alpn_protocols(
    builder: MutPointer[rustls_client_config_builder, _], protocols: ImmPointer[rustls_slice_bytes, _], len: c_size_t
) -> rustls_result:
    """Set the ALPN protocol list to the given protocols.

    `protocols` must point to a buffer of `rustls_slice_bytes` (built by the caller) with `len`
    elements.

    Each element of the buffer must be a `rustls_slice_bytes` whose
    data field points to a single ALPN protocol ID.

    Standard ALPN protocol IDs are defined in the [IANA registry].

    This function makes a copy of the data in `protocols` and does not retain
    any pointers, so the caller can free the pointed-to memory after calling.

    See also the rustls documentation for [`ClientConfig::alpn_protocols`].

    [IANA registry]: https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml#alpn-protocol-ids
    [`ClientConfig::alpn_protocols`]: https://docs.rs/rustls/latest/rustls/client/struct.ClientConfig.html#structfield.alpn_protocols

    Args:
        builder: The `rustls_client_config_builder` to use.
        protocols: The ALPN protocol names.
        len: The number of `protocols`.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_config_builder_set_alpn_protocols", rustls_result](builder, protocols, len)
    else:
        return rustls()._rustls_client_config_builder_set_alpn_protocols(builder, protocols, len)


def rustls_client_config_builder_set_check_selected_alpn(
    config: MutPointer[rustls_client_config_builder, _], enable: Bool
):
    """Enable or disable verifying the selected ALPN was offered.

    The default is `true`.

    See also the rustls documentation for [`ClientConfig::check_selected_alpn`].

    [`ClientConfig::check_selected_alpn`]: https://docs.rs/rustls/latest/rustls/struct.ClientConfig.html#structfield.check_selected_alpn

    Args:
        config: The `rustls_client_config_builder` to use.
        enable: Whether to enable the setting.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_client_config_builder_set_check_selected_alpn", NoneType](config, enable)
    else:
        rustls()._rustls_client_config_builder_set_check_selected_alpn(config, enable)


def rustls_client_config_builder_set_send_ticket_request(
    builder: MutPointer[rustls_client_config_builder, _], new_session_count: UInt8, resumption_count: UInt8
) -> rustls_result:
    """Request a specific number of TLS 1.3 session tickets.

    This is done via the RFC 9149 `ticket_request` extension.

    `new_session_count` is the number of tickets desired when the server
    negotiates a new connection, and `resumption_count` the number desired
    when the server resumes using a presented ticket.

    By default the extension is not sent. Note that servers are free to
    ignore the request, it is only a hint.

    See also the rustls documentation for [`ClientConfig::send_ticket_request`].

    [`ClientConfig::send_ticket_request`]: https://docs.rs/rustls/latest/rustls/struct.ClientConfig.html#structfield.send_ticket_request

    Args:
        builder: The `rustls_client_config_builder` to use.
        new_session_count: The number of tickets to request for a new session.
        resumption_count: The number of tickets to request when resuming a session.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_config_builder_set_send_ticket_request", rustls_result](
            builder, new_session_count, resumption_count
        )
    else:
        return rustls()._rustls_client_config_builder_set_send_ticket_request(
            builder, new_session_count, resumption_count
        )


def rustls_client_config_builder_set_enable_sni(config: MutPointer[rustls_client_config_builder, _], enable: Bool):
    """Enable or disable SNI.

    See also the rustls documentation for [`ClientConfig::enable_sni`].

    [`ClientConfig::enable_sni`]: https://docs.rs/rustls/latest/rustls/struct.ClientConfig.html#structfield.enable_sni

    Args:
        config: The `rustls_client_config_builder` to use.
        enable: Whether to enable the setting.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_client_config_builder_set_enable_sni", NoneType](config, enable)
    else:
        rustls()._rustls_client_config_builder_set_enable_sni(config, enable)


def rustls_client_config_builder_set_certified_key(
    builder: MutPointer[rustls_client_config_builder, _],
    certified_keys: ImmPointer[ImmExternalPointer[rustls_certified_key], _],
    certified_keys_len: c_size_t,
) -> rustls_result:
    """Provide the configuration a list of certificates where the connection
    will select the first one that is compatible with the server's signature
    verification capabilities.

    Clients that want to support both ECDSA and RSA certificates will want the
    ECSDA to go first in the list.

    The built configuration will keep a reference to all certified keys
    provided. The client may `rustls_certified_key_free()` afterwards
    without the configuration losing them. The same certified key may also
    be used in multiple configs.

    EXPERIMENTAL: installing a client authentication callback will replace any
    configured certified keys and vice versa.

    Args:
        builder: The `rustls_client_config_builder` to use.
        certified_keys: The certified keys to choose from.
        certified_keys_len: The number of `certified_keys`.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_config_builder_set_certified_key", rustls_result](
            builder, certified_keys, certified_keys_len
        )
    else:
        return rustls()._rustls_client_config_builder_set_certified_key(builder, certified_keys, certified_keys_len)


def rustls_client_config_builder_set_key_log_file(
    builder: MutPointer[rustls_client_config_builder, _]
) -> rustls_result:
    """Log key material to the file specified by the `SSLKEYLOGFILE` environment variable.

    The key material will be logged in the [NSS key log format] and is compatible
    with tools like Wireshark.

    Secrets logged in this manner are **extremely sensitive** and can break the security
    of past, present and future sessions.

    For more control over which secrets are logged, or to customize the format, prefer
    `rustls_client_config_builder_set_key_log`.

    [NSS key log format]: https://developer.mozilla.org/en-US/docs/Mozilla/Projects/NSS/Key_Log_Format

    Args:
        builder: The `rustls_client_config_builder` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_config_builder_set_key_log_file", rustls_result](builder)
    else:
        return rustls()._rustls_client_config_builder_set_key_log_file(builder)


def rustls_client_config_builder_set_key_log(
    builder: MutPointer[rustls_client_config_builder, _],
    log_cb: rustls_keylog_log_callback,
    will_log_cb: Optional[rustls_keylog_will_log_callback],
) -> rustls_result:
    """Provide callbacks to manage logging key material.

    The `log_cb` argument is mandatory and must not be `NULL` or a `NullParameter` error is
    returned. The `log_cb` will be invoked with a `client_random` to identify the relevant session,
    a `label` to identify the purpose of the `secret`, and the `secret` itself. See the
    rustls documentation for [`KeyLog::log`] for more information on possible labels.

    The `will_log_cb` may be `NULL`, in which case all key material will be provided to
    the `log_cb`. By providing a custom `will_log_cb` you may return `0` for labels you don't
    wish to log, and non-zero for labels you _do_ wish to log as a performance optimization.

    Both callbacks **must** be thread-safe. Arguments provided to the callback live only for as
    long as the callback is executing and are not valid after the callback returns. The
    callbacks must not retain references to the provided data.

    Secrets provided to the `log_cb` are **extremely sensitive** and can break the security
    of past, present and future sessions.

    See also `rustls_client_config_builder_set_key_log_file` for a simpler way to log
    to a file specified by the `SSLKEYLOGFILE` environment variable.

    [`KeyLog::log`]: https://docs.rs/rustls/latest/rustls/trait.KeyLog.html#tymethod.log

    Args:
        builder: The `rustls_client_config_builder` to use.
        log_cb: The callback that receives key material.
        will_log_cb: The callback that decides which labels are logged, or `None` to log all of them.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_config_builder_set_key_log", rustls_result](
            builder, log_cb, _c_fn_ptr(will_log_cb)
        )
    else:
        return rustls()._rustls_client_config_builder_set_key_log(builder, log_cb, _c_fn_ptr(will_log_cb))


def rustls_client_config_builder_enable_ech(
    builder: MutPointer[rustls_client_config_builder, _],
    ech_config_list_bytes: ImmPointer[UInt8, _],
    ech_config_list_bytes_size: c_size_t,
    hpke: ImmPointer[rustls_hpke, _],
) -> rustls_result:
    """Configure the client for Encrypted Client Hello (ECH).

    This requires providing a TLS encoded list of ECH configurations that should
    have been retrieved from the DNS HTTPS record for the domain you intend to connect to.
    This should be done using DNS-over-HTTPS to avoid leaking the domain name you are
    connecting to ahead of the TLS handshake.

    At least one of the ECH configurations must be compatible with the provided `rustls_hpke`
    instance. See `rustls_supported_hpke()` for more information.

    Calling this function will replace any existing ECH configuration set by
    previous calls to `rustls_client_config_builder_enable_ech()` or
    `rustls_client_config_builder_enable_ech_grease()`.

    The provided `ech_config_list_bytes` and `rustls_hpke` must not be NULL or an
    error will be returned. The caller maintains ownership of the ECH config list TLS bytes
    and `rustls_hpke` instance. This function does not retain any reference to
    `ech_config_list_bytes`.

    A `RUSTLS_RESULT_BUILDER_INCOMPATIBLE_TLS_VERSIONS` error is returned if the builder's
    TLS versions have been customized via `rustls_client_config_builder_new_custom()`
    and the customization isn't "only TLS 1.3". ECH may only be used with TLS 1.3.

    Args:
        builder: The `rustls_client_config_builder` to use.
        ech_config_list_bytes: The TLS-encoded ECH config list.
        ech_config_list_bytes_size: The length of `ech_config_list_bytes`, in bytes.
        hpke: The HPKE suites to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_config_builder_enable_ech", rustls_result](
            builder, ech_config_list_bytes, ech_config_list_bytes_size, hpke
        )
    else:
        return rustls()._rustls_client_config_builder_enable_ech(
            builder, ech_config_list_bytes, ech_config_list_bytes_size, hpke
        )


def rustls_client_config_builder_enable_ech_grease(
    builder: MutPointer[rustls_client_config_builder, _], hpke: ImmPointer[rustls_hpke, _]
) -> rustls_result:
    """Configure the client for GREASE Encrypted Client Hello (ECH).

    This is a feature to prevent ossification of the TLS handshake by acting as though
    ECH were configured for an imaginary ECH config generated with one of the
    `rustls_hpke` supported suites, chosen at random.

    The provided `rustls_client_config_builder` and `rustls_hpke` must not be NULL or an
    error will be returned. The caller maintains ownership of both the
    `rustls_client_config_builder` and the `rustls_hpke` instance.

    Calling this function will replace any existing ECH configuration set by
    previous calls to `rustls_client_config_builder_enable_ech()` or
    `rustls_client_config_builder_enable_ech_grease()`.

    A `RUSTLS_RESULT_BUILDER_INCOMPATIBLE_TLS_VERSIONS` error is returned if the builder's
    TLS versions have been customized via `rustls_client_config_builder_new_custom()`
    and the customization isn't "only TLS 1.3". ECH may only be used with TLS 1.3.

    Args:
        builder: The `rustls_client_config_builder` to use.
        hpke: The HPKE suites to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_config_builder_enable_ech_grease", rustls_result](builder, hpke)
    else:
        return rustls()._rustls_client_config_builder_enable_ech_grease(builder, hpke)


def rustls_client_config_builder_build(
    builder: MutPointer[rustls_client_config_builder, _],
    config_out: MutPointer[Optional[ImmExternalPointer[rustls_client_config]], _],
) -> rustls_result:
    """Turn a mutable `rustls_client_config_builder` into a const `rustls_client_config`
    (read-only).

    This function takes ownership of `builder`. The caller must not use or free the builder
    after calling this function, regardless of the result.

    On `RUSTLS_RESULT_OK`, `config_out` receives a config owned by the caller, which must
    eventually be freed with `rustls_client_config_free`. On error, `config_out` is unchanged.

    Args:
        builder: The `rustls_client_config_builder` to use.
        config_out: OUT: The built config.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_config_builder_build", rustls_result](builder, config_out)
    else:
        return rustls()._rustls_client_config_builder_build(builder, config_out)


def rustls_client_config_builder_free(config: MutPointer[rustls_client_config_builder, _]):
    """Free a `rustls_client_config_builder` without building it into a
    `rustls_client_config`.

    Do not call this after `rustls_client_config_builder_build`, which consumes and frees the
    builder. Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        config: The `rustls_client_config_builder` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_client_config_builder_free", NoneType](config)
    else:
        rustls()._rustls_client_config_builder_free(config)


def rustls_client_config_fips(config: ImmPointer[rustls_client_config, _]) -> Bool:
    """Returns true if a `rustls_connection` created from the `rustls_client_config` will
    operate in FIPS mode.

    This is different from `rustls_crypto_provider_fips` which is concerned
    only with cryptography, whereas this also covers TLS-level configuration that NIST
    recommends, as well as ECH HPKE suites if applicable.

    Args:
        config: The `rustls_client_config` to use.

    Returns:
        Whether it is FIPS compatible.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_config_fips", Bool](config)
    else:
        return rustls()._rustls_client_config_fips(config)


def rustls_client_config_free(config: ImmPointer[rustls_client_config, _]):
    """Release the caller's reference to a `rustls_client_config` previously returned from
    `rustls_client_config_builder_build`.

    Existing client connections may still hold internal references to the atomically
    reference-counted Rust object. Regardless, the caller must not use `config` after this
    function returns.

    Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        config: The `rustls_client_config` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_client_config_free", NoneType](config)
    else:
        rustls()._rustls_client_config_free(config)


def rustls_client_connection_new(
    config: ImmPointer[rustls_client_config, _],
    server_name: ImmPointer[c_char, _],
    conn_out: MutPointer[Optional[MutExternalPointer[rustls_connection]], _],
) -> rustls_result:
    """Create a new client `rustls_connection`.

    If this returns `RUSTLS_RESULT_OK`, the memory pointed to by `conn_out` is modified to
    point at a valid `rustls_connection`. The caller now owns the `rustls_connection`
    and must call `rustls_connection_free` when done with it.

    This function copies the contents of `server_name`.

    The connection retains an internal reference to `config`. This function
    does not take ownership of the caller's config pointer.

    Uses the `rustls_client_config` to determine ALPN protocol support. Prefer
    `rustls_client_connection_new_alpn` to customize this per-connection.

    If this returns an error code, the memory pointed to by `conn_out` remains
    unchanged.

    The `server_name` parameter can contain a hostname or an IP address in
    textual form (IPv4 or IPv6). This function will return an error if it
    cannot be parsed as one of those types. It must be NUL-terminated.

    Args:
        config: The `rustls_client_config` to use.
        server_name: The null-terminated name of the server: a hostname or an IP address in textual form.
        conn_out: OUT: The new connection.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_connection_new", rustls_result](config, server_name, conn_out)
    else:
        return rustls()._rustls_client_connection_new(config, server_name, conn_out)


def rustls_client_connection_new_alpn(
    config: ImmPointer[rustls_client_config, _],
    server_name: ImmPointer[c_char, _],
    alpn_protocols: ImmPointer[rustls_slice_bytes, _],
    alpn_protocols_len: c_size_t,
    conn_out: MutPointer[Optional[MutExternalPointer[rustls_connection]], _],
) -> rustls_result:
    """Create a new client `rustls_connection` with custom ALPN protocols.

    Operates the same as `rustls_client_connection_new`, but allows specifying
    custom per-connection ALPN protocols instead of inheriting ALPN protocols
    from the `rustls_client_config`.

    If this returns `RUSTLS_RESULT_OK`, the memory pointed to by `conn_out` is modified to
    point at a valid `rustls_connection`. The caller now owns the `rustls_connection`
    and must call `rustls_connection_free` when done with it.

    This function copies the contents of `server_name`.

    The connection retains an internal reference to `config`. This function
    does not take ownership of the caller's config pointer.

    If this returns an error code, the memory pointed to by `conn_out` remains
    unchanged.

    The `server_name` parameter can contain a hostname or an IP address in
    textual form (IPv4 or IPv6). This function will return an error if it
    cannot be parsed as one of those types. It must be NUL-terminated.

    `alpn_protocols` must point to a buffer of `rustls_slice_bytes` (built by the caller)
    with `alpn_protocols_len` elements. Each element of the buffer must be a `rustls_slice_bytes`
    whose data field points to a single ALPN protocol ID. This function makes a copy of the
    data in `alpn_protocols` and does not retain any pointers, so the caller can free the
    pointed-to memory after calling.

    Standard ALPN protocol IDs are defined in the [IANA registry].

    [IANA registry]: https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml#alpn-protocol-ids

    Args:
        config: The `rustls_client_config` to use.
        server_name: The null-terminated name of the server: a hostname or an IP address in textual form.
        alpn_protocols: The ALPN protocol names.
        alpn_protocols_len: The number of `alpn_protocols`.
        conn_out: OUT: The new connection.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_connection_new_alpn", rustls_result](
            config, server_name, alpn_protocols, alpn_protocols_len, conn_out
        )
    else:
        return rustls()._rustls_client_connection_new_alpn(
            config, server_name, alpn_protocols, alpn_protocols_len, conn_out
        )
