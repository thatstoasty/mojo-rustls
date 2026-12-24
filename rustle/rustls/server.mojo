"""Server configs and connections."""
from rustle.rustls.api import rustls
from rustle.rustls.certificate import rustls_certified_key
from rustle.rustls.connection import rustls_connection
from rustle.rustls.crypto_provider import rustls_crypto_provider
from rustle.rustls.keylog import rustls_keylog_log_callback, rustls_keylog_will_log_callback
from rustle.rustls.result import rustls_result
from rustle.rustls.session import rustls_session_store_get_callback, rustls_session_store_put_callback
from rustle.rustls.slice import rustls_slice_bytes, rustls_slice_slice_bytes, rustls_slice_u16, rustls_str
from rustle.rustls.types import (
    RUSTLS_LINK_STATIC,
    FunctionUnavailableError,
    ImmExternalPointer,
    MutExternalPointer,
    _c_fn_ptr,
)
from rustle.rustls.verifier import rustls_client_cert_verifier
from std.ffi import c_size_t, external_call


comptime rustls_client_hello_userdata = Optional[MutExternalPointer[NoneType]]
"""Any context information the callback will receive when invoked."""


struct rustls_server_config(Movable):
    """A server config that is done being constructed and is now read-only.

    Under the hood, this object corresponds to an `Arc<ServerConfig>`.

    See also the rustls documentation for [`ServerConfig`].

    [`ServerConfig`]: https://docs.rs/rustls/latest/rustls/struct.ServerConfig.html
    """

    pass


struct rustls_server_config_builder(Movable):
    """A server config being constructed.

    A builder can be modified by, e.g. `rustls_server_config_builder_set_certified_keys`.
    Once you're done configuring settings, call `rustls_server_config_builder_build`
    to turn it into a `rustls_server_config`.

    Alternatively, if an error occurs or, you don't wish to build a config,
    call `rustls_server_config_builder_free` to free the builder directly.

    This object is not safe for concurrent mutation.

    See also the rustls documentation for [`ConfigBuilder`].

    [`ConfigBuilder`]: https://docs.rs/rustls/latest/rustls/struct.ConfigBuilder.html
    """

    pass


@fieldwise_init
struct rustls_client_hello(Copyable):
    """The TLS ClientHello information provided to a `rustls_client_hello_callback`.

    `server_name` is the value of the server name indication (SNI) extension provided
    by the client. If the client did not send an SNI, the length of this
    `rustls_str` will be 0.

    `signature_schemes` carries the values supplied by the client or, if the
    client did not send this TLS extension, the default schemes in the rustls library.
    See the rustls documentation for [`SignatureScheme`] for more information.

    `named_groups` carries the values of the `named_groups` extension sent by the
    client. If the client did not send a `named_groups` extension, the length of
    this `rustls_slice_u16` will be 0. The meaning of this extension differs
    based on TLS version. See the rustls documentation for
    [`ClientHello::named_groups`] for more information.

    `alpn` carries the list of ALPN protocol names that the client proposed to
    the server. Again, the length of this list will be 0 if none were supplied.

    All this data, when passed to a callback function, is only accessible during
    the call and may not be modified. Users of this API must copy any values that
    they want to access after the callback returns.

    EXPERIMENTAL: this feature of rustls-ffi is likely to change in the future, as
    the rustls library is re-evaluating its current approach to ClientHello handling.

    [`SignatureScheme`]: https://docs.rs/rustls/latest/rustls/enum.SignatureScheme.html
    [`ClientHello::named_groups`]: https://rustls.dev/docs/server/struct.ClientHello.html#method.named_groups
    """

    var server_name: rustls_str
    """The name of the server."""
    var signature_schemes: rustls_slice_u16
    """The signature schemes the client supports."""
    var named_groups: rustls_slice_u16
    """The key exchange groups the client supports."""
    var alpn: Optional[ImmExternalPointer[rustls_slice_slice_bytes]]
    """The ALPN protocol names the client proposed."""


comptime rustls_client_hello_callback = def(rustls_client_hello_userdata, ImmExternalPointer[rustls_client_hello]) abi(
    "C"
) thin -> Optional[ImmExternalPointer[rustls_certified_key]]
"""Prototype of a callback that can be installed by the application at the
`rustls_server_config`.

This callback will be invoked by a `rustls_connection` once the TLS ClientHello
message has been received.

`userdata` will be set based on `rustls_connection_set_userdata`.

`hello` contains the client parameters parsed by rustls. See the definition of
`rustls_client_hello` for details.

**Note:**

- The passed-in `hello` and all its values are only valid during the callback invocation.
- The callback must be safe to call multiple times concurrently
  with the same `userdata`, unless there is only a single config and connection
  where it is installed.

EXPERIMENTAL: this feature of rustls-ffi is likely to change in the future, as
the rustls library is re-evaluating its current approach to ClientHello handling.
"""


def rustls_server_config_builder_new() raises FunctionUnavailableError -> (
    Optional[MutExternalPointer[rustls_server_config_builder]]
):
    """Create a `rustls_server_config_builder` using the process default crypto provider.

    Caller owns the memory and must eventually call `rustls_server_config_builder_build`,
    then free the resulting `rustls_server_config`.

    Alternatively, if an error occurs or, you don't wish to build a config, call
    `rustls_server_config_builder_free` to free the builder directly.

    This uses the process default provider's values for the cipher suites and key exchange
    groups, as well as safe defaults for protocol versions.

    Deprecated: use `rustls_server_config_builder_new_custom()` with an explicit crypto provider.

    Returns:
        A pointer to the `rustls_server_config_builder`, or `None` if there is none.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_server_config_builder_new`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_server_config_builder_new", Optional[MutExternalPointer[rustls_server_config_builder]]
        ]()
    else:
        guard case .some(func) = rustls()._rustls_server_config_builder_new else:
            raise FunctionUnavailableError("rustls_server_config_builder_new")
        return func()


def rustls_server_config_builder_new_custom(
    provider: ImmPointer[rustls_crypto_provider, _],
    tls_versions: ImmPointer[UInt16, _],
    tls_versions_len: c_size_t,
    builder_out: MutPointer[Optional[MutExternalPointer[rustls_server_config_builder]], _],
) -> rustls_result:
    """Create a `rustls_server_config_builder` using the specified crypto provider.

    Caller owns the memory and must eventually call `rustls_server_config_builder_build`,
    then free the resulting `rustls_server_config`.

    Alternatively, if an error occurs or, you don't wish to build a config, call
    `rustls_server_config_builder_free` to free the builder directly.

    `tls_versions` sets the TLS protocol versions to use when negotiating a TLS session.
    Each value is a protocol version as defined in RFC 8446, sections 4.2.1 and 5.1.
    Some values are defined in
    `rustls_tls_version` for convenience.

    `tls_versions` will only be used during the call and the application retains
    ownership. `tls_versions_len` is the number of consecutive `uint16_t` pointed
    to by `tls_versions`.

    On `RUSTLS_RESULT_OK`, `builder_out` receives a builder owned by the caller.
    It must eventually be passed to `rustls_server_config_builder_build` or freed with
    `rustls_server_config_builder_free`. On error, `builder_out` is unchanged.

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
        return external_call["rustls_server_config_builder_new_custom", rustls_result](
            provider, tls_versions, tls_versions_len, builder_out
        )
    else:
        return rustls()._rustls_server_config_builder_new_custom(provider, tls_versions, tls_versions_len, builder_out)


def rustls_server_config_builder_set_client_verifier(
    builder: MutPointer[rustls_server_config_builder, _], verifier: ImmPointer[rustls_client_cert_verifier, _]
):
    """Configure a `rustls_server_config_builder` to verify client certificates.
    Client authentication is disabled unless this function is called.

    To require client certificates that chain to a custom set of roots:

    1. Create a `rustls_root_cert_store_builder` with
       `rustls_root_cert_store_builder_new`.
    2. Add roots with `rustls_root_cert_store_builder_add_pem` or
       `rustls_root_cert_store_builder_load_roots_from_file`, then call
       `rustls_root_cert_store_builder_build`.
    3. Pass the crypto provider and store to
       `rustls_web_pki_client_cert_verifier_builder_new_with_provider`, then call
       `rustls_web_pki_client_cert_verifier_builder_build`.
    4. Pass the resulting verifier to this function.

    This function increases the reference count of `verifier` and does not
    take ownership. The caller must still free its verifier pointer with
    `rustls_client_cert_verifier_free` when it is no longer needed.

    Args:
        builder: The `rustls_server_config_builder` to use.
        verifier: The `rustls_client_cert_verifier` to use.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_server_config_builder_set_client_verifier", NoneType](builder, verifier)
    else:
        rustls()._rustls_server_config_builder_set_client_verifier(builder, verifier)


def rustls_server_config_builder_set_key_log_file(
    builder: MutPointer[rustls_server_config_builder, _]
) -> rustls_result:
    """Log key material to the file specified by the `SSLKEYLOGFILE` environment variable.

    The key material will be logged in the [NSS key log format] and is compatible
    with tools like Wireshark.

    Secrets logged in this manner are **extremely sensitive** and can break the security
    of past, present and future sessions.

    For more control over which secrets are logged, or to customize the format, prefer
    `rustls_server_config_builder_set_key_log`.

    [NSS key log format]: https://developer.mozilla.org/en-US/docs/Mozilla/Projects/NSS/Key_Log_Format

    Args:
        builder: The `rustls_server_config_builder` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_config_builder_set_key_log_file", rustls_result](builder)
    else:
        return rustls()._rustls_server_config_builder_set_key_log_file(builder)


def rustls_server_config_builder_set_key_log(
    builder: MutPointer[rustls_server_config_builder, _],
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

    See also `rustls_server_config_builder_set_key_log_file` for a simpler way to log
    to a file specified by the `SSLKEYLOGFILE` environment variable.

    [`KeyLog::log`]: https://docs.rs/rustls/latest/rustls/trait.KeyLog.html#tymethod.log

    Args:
        builder: The `rustls_server_config_builder` to use.
        log_cb: The callback that receives key material.
        will_log_cb: The callback that decides which labels are logged, or `None` to log all of them.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_config_builder_set_key_log", rustls_result](
            builder, log_cb, _c_fn_ptr(will_log_cb)
        )
    else:
        return rustls()._rustls_server_config_builder_set_key_log(builder, log_cb, _c_fn_ptr(will_log_cb))


def rustls_server_config_builder_free(config: MutPointer[rustls_server_config_builder, _]):
    """Free a `rustls_server_config_builder` without building it into a
    `rustls_server_config`.

    Do not call this after `rustls_server_config_builder_build`, which consumes and frees the
    builder. Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        config: The `rustls_server_config_builder` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_server_config_builder_free", NoneType](config)
    else:
        rustls()._rustls_server_config_builder_free(config)


def rustls_server_config_builder_set_ignore_client_order(
    builder: MutPointer[rustls_server_config_builder, _], ignore: Bool
) -> rustls_result:
    """With `ignore` != 0, the server will ignore the client ordering of cipher
    suites, aka preference, during handshake and respect its own ordering
    as configured.

    See also the rustls documentation for [`ServerConfig::ignore_client_order`].

    [`ServerConfig::ignore_client_order`]: https://docs.rs/rustls/latest/rustls/struct.ServerConfig.html#structfield.ignore_client_order

    Args:
        builder: The `rustls_server_config_builder` to use.
        ignore: Whether to ignore the client's cipher suite order.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_config_builder_set_ignore_client_order", rustls_result](builder, ignore)
    else:
        return rustls()._rustls_server_config_builder_set_ignore_client_order(builder, ignore)


def rustls_server_config_builder_set_send_tls13_tickets(
    builder: MutPointer[rustls_server_config_builder, _], n: c_size_t
) -> rustls_result:
    """Set the number of TLS 1.3 NewSessionTickets sent after a full handshake.

    Setting this to 0 disables session ticket issuance entirely.

    See also the rustls documentation for [`ServerConfig::send_tls13_tickets`].

    [`ServerConfig::send_tls13_tickets`]: https://docs.rs/rustls/latest/rustls/server/struct.ServerConfig.html#structfield.send_tls13_tickets

    Args:
        builder: The `rustls_server_config_builder` to use.
        n: The number of tickets to send.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_config_builder_set_send_tls13_tickets", rustls_result](builder, n)
    else:
        return rustls()._rustls_server_config_builder_set_send_tls13_tickets(builder, n)


def rustls_server_config_builder_set_max_tls13_tickets(
    builder: MutPointer[rustls_server_config_builder, _], max: c_size_t
) -> rustls_result:
    """Set the upper bound on the number of TLS 1.3 tickets sent in response to a client.

    This modifies the server's response to a client's RFC 9149 `ticket_request` extension.

    A client requesting `n` tickets receives `min(n, max)`. Setting this to
    0 (the default) ignores client requests entirely, clients get the configured
    `send_tls13_tickets` count regardless.

    See also the rustls documentation for [`ServerConfig::max_tls13_tickets`].

    [`ServerConfig::max_tls13_tickets`]: https://docs.rs/rustls/latest/rustls/server/struct.ServerConfig.html#structfield.max_tls13_tickets

    Args:
        builder: The `rustls_server_config_builder` to use.
        max: The maximum number of tickets to send.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_config_builder_set_max_tls13_tickets", rustls_result](builder, max)
    else:
        return rustls()._rustls_server_config_builder_set_max_tls13_tickets(builder, max)


def rustls_server_config_builder_set_alpn_protocols(
    builder: MutPointer[rustls_server_config_builder, _], protocols: ImmPointer[rustls_slice_bytes, _], len: c_size_t
) -> rustls_result:
    """Set the ALPN protocol list to the given protocols.

    `protocols` must point to a buffer of `rustls_slice_bytes` (built by the caller)
    with `len` elements. Each element of the buffer must point to a slice of bytes that
    contains a single ALPN protocol from the [IANA registry].

    This function makes a copy of the data in `protocols` and does not retain
    any pointers, so the caller can free the pointed-to memory after calling.

    See also the rustls documentation for [`ServerConfig::alpn_protocols`].

    [IANA registry]: https://www.iana.org/assignments/tls-extensiontype-values/tls-extensiontype-values.xhtml#alpn-protocol-ids
    [`ServerConfig::alpn_protocols`]: https://docs.rs/rustls/latest/rustls/server/struct.ServerConfig.html#structfield.alpn_protocols

    Args:
        builder: The `rustls_server_config_builder` to use.
        protocols: The ALPN protocol names.
        len: The number of `protocols`.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_config_builder_set_alpn_protocols", rustls_result](builder, protocols, len)
    else:
        return rustls()._rustls_server_config_builder_set_alpn_protocols(builder, protocols, len)


def rustls_server_config_builder_set_certified_keys(
    builder: MutPointer[rustls_server_config_builder, _],
    certified_keys: ImmPointer[ImmExternalPointer[rustls_certified_key], _],
    certified_keys_len: c_size_t,
) -> rustls_result:
    """Provide the configuration a list of certificates where the connection
    will select the first one that is compatible with the client's signature
    verification capabilities.

    Servers that want to support both ECDSA and RSA certificates will want
    the ECDSA certificate to go first in the list.

    Load the private key with `rustls_crypto_provider_load_key` and build a certified
    key with `rustls_certified_key_build_with_signing_key`. Pass the resulting
    `rustls_certified_key` pointer to this function. The builder and built
    configuration keep a reference to each certified key, so the caller may
    call `rustls_certified_key_free()` after this function returns. The same
    certified key may also be used in multiple configs.

    EXPERIMENTAL: installing a client_hello callback will replace any
    configured certified keys and vice versa.

    Args:
        builder: The `rustls_server_config_builder` to use.
        certified_keys: The certified keys to choose from.
        certified_keys_len: The number of `certified_keys`.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_config_builder_set_certified_keys", rustls_result](
            builder, certified_keys, certified_keys_len
        )
    else:
        return rustls()._rustls_server_config_builder_set_certified_keys(builder, certified_keys, certified_keys_len)


def rustls_server_config_builder_build(
    builder: MutPointer[rustls_server_config_builder, _],
    config_out: MutPointer[Optional[ImmExternalPointer[rustls_server_config]], _],
) -> rustls_result:
    """Turn a mutable `rustls_server_config_builder` into a const `rustls_server_config`
    (read-only). The constructed `rustls_server_config` will be written to the `config_out`
    pointer when this function returns `RUSTLS_RESULT_OK`.

    This function takes ownership of `builder`. The caller must not use or free the builder
    after calling this function, regardless of the result.

    On `RUSTLS_RESULT_OK`, `config_out` receives a config owned by the caller, which must
    eventually be freed with `rustls_server_config_free`. On error, `config_out` is unchanged.

    This function may return an error if no process default crypto provider has been set
    and the builder was constructed using `rustls_server_config_builder_new`, or if no
    certificate resolver was set.

    Args:
        builder: The `rustls_server_config_builder` to use.
        config_out: OUT: The built config.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_config_builder_build", rustls_result](builder, config_out)
    else:
        return rustls()._rustls_server_config_builder_build(builder, config_out)


def rustls_server_config_fips(config: ImmPointer[rustls_server_config, _]) -> Bool:
    """Returns true if a `rustls_connection` created from the `rustls_server_config` will
    operate in FIPS mode.

    This is different from `rustls_crypto_provider_fips` which is concerned
    only with cryptography, whereas this also covers TLS-level configuration that NIST
    recommends, as well as ECH HPKE suites if applicable.

    Args:
        config: The `rustls_server_config` to use.

    Returns:
        Whether it is FIPS compatible.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_config_fips", Bool](config)
    else:
        return rustls()._rustls_server_config_fips(config)


def rustls_server_config_free(config: ImmPointer[rustls_server_config, _]):
    """Release the caller's reference to a `rustls_server_config` previously returned from
    `rustls_server_config_builder_build`.

    Existing server connections may still hold internal references to the atomically
    reference-counted Rust object. Regardless, the caller must not use `config` after this
    function returns.

    Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        config: The `rustls_server_config` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_server_config_free", NoneType](config)
    else:
        rustls()._rustls_server_config_free(config)


def rustls_server_connection_new(
    config: ImmPointer[rustls_server_config, _],
    conn_out: MutPointer[Optional[MutExternalPointer[rustls_connection]], _],
) -> rustls_result:
    """Create a new `rustls_connection` containing a server connection, and return it.

    It is returned in the output parameter `conn_out`.

    If this returns an error code, the memory pointed to by `conn_out` remains unchanged.

    If this returns a non-error, the memory pointed to by `conn_out` is modified to point
    at a valid `rustls_connection`

    The caller now owns the `rustls_connection` and must call `rustls_connection_free` when
    done with it.

    The connection retains an internal reference to `config`. This function
    does not take ownership of the caller's config pointer.

    Args:
        config: The `rustls_server_config` to use.
        conn_out: OUT: The new connection.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_connection_new", rustls_result](config, conn_out)
    else:
        return rustls()._rustls_server_connection_new(config, conn_out)


def rustls_server_connection_get_server_name(conn: ImmPointer[rustls_connection, _]) -> rustls_str:
    """Returns a `rustls_str` reference to the server name sent by the client in a server name
    indication (SNI) extension.

    The returned `rustls_str` is valid until the next mutating function call affecting the
    connection. A mutating function call is one where the first argument is a mutable pointer to
    `rustls_connection` (as opposed to a const pointer). The caller does not need to free the
    `rustls_str`.

    Returns a zero-length `rustls_str` if:

    - the connection is not a server connection.
    - the connection is a server connection but the SNI extension in the ClientHello has not
      been processed during the handshake yet. Check `rustls_connection_is_handshaking`.
    - the SNI value contains null bytes.

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        The server name, or an empty string if there is none.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_connection_get_server_name", rustls_str](conn)
    else:
        return rustls()._rustls_server_connection_get_server_name(conn)


def rustls_server_config_builder_set_hello_callback(
    builder: MutPointer[rustls_server_config_builder, _], callback: rustls_client_hello_callback
) -> rustls_result:
    """Register a callback to be invoked when a connection created from this config
    sees a TLS ClientHello message. If `userdata` has been set with
    `rustls_connection_set_userdata`, it will be passed to the callback.
    Otherwise the userdata param passed to the callback will be NULL.

    Any existing `ResolvesServerCert` implementation currently installed in the
    `rustls_server_config` will be replaced. This also means registering twice
    will overwrite the first registration. It is not permitted to pass a NULL
    value for `callback`.

    EXPERIMENTAL: this feature of rustls-ffi is likely to change in the future, as
    the rustls library is re-evaluating its current approach to ClientHello handling.
    Installing a client_hello callback will replace any configured certified keys
    and vice versa. Same holds true for the set_certified_keys variant.

    Args:
        builder: The `rustls_server_config_builder` to use.
        callback: The callback to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_server_config_builder_set_hello_callback", rustls_result](builder, callback)
    else:
        return rustls()._rustls_server_config_builder_set_hello_callback(builder, callback)


def rustls_client_hello_select_certified_key(
    hello: ImmPointer[rustls_client_hello, _],
    certified_keys: ImmPointer[ImmExternalPointer[rustls_certified_key], _],
    certified_keys_len: c_size_t,
    out_key: MutPointer[Optional[ImmExternalPointer[rustls_certified_key]], _],
) -> rustls_result:
    """Select a `rustls_certified_key` from the list that matches the cryptographic
    parameters of a TLS ClientHello.

    Note that this does not do any SNI matching. The input certificates should
    already have been filtered to ones matching the SNI from the ClientHello.

    This is intended for servers that are configured with several keys for the
    same domain name(s), for example ECDSA and RSA types. The presented keys are
    inspected in the order given and keys first in the list are given preference,
    all else being equal. However rustls is free to choose whichever it considers
    to be the best key with its knowledge about security issues and possible future
    extensions of the protocol.

    Return `RUSTLS_RESULT_OK` if a key was selected and `RUSTLS_RESULT_NOT_FOUND`
    if none was suitable.

    On success, `out_key` is set to one of the pointers from `certified_keys`. The function does
    not take ownership or increment the reference count. The returned pointer remains valid only
    while the caller keeps the corresponding input key alive and must not be freed separately.

    On error, `out_key` is unchanged.

    Args:
        hello: The `rustls_client_hello` to use.
        certified_keys: The certified keys to choose from.
        certified_keys_len: The number of `certified_keys`.
        out_key: OUT: The selected certified key.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_client_hello_select_certified_key", rustls_result](
            hello, certified_keys, certified_keys_len, out_key
        )
    else:
        return rustls()._rustls_client_hello_select_certified_key(hello, certified_keys, certified_keys_len, out_key)


def rustls_server_config_builder_set_persistence(
    builder: MutPointer[rustls_server_config_builder, _],
    get_cb: rustls_session_store_get_callback,
    put_cb: rustls_session_store_put_callback,
):
    """Register callbacks for persistence of TLS session IDs and secrets. Both
    keys and values are highly sensitive data, containing enough information
    to break the security of the connections involved.

    If `builder`, `get_cb`, or `put_cb` are NULL, this function will return
    immediately without doing anything.

    If `userdata` has been set with `rustls_connection_set_userdata`, it
    will be passed to the callbacks. Otherwise the userdata param passed to
    the callbacks will be NULL.

    Args:
        builder: The `rustls_server_config_builder` to use.
        get_cb: The callback that looks up a session.
        put_cb: The callback that stores a session.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_server_config_builder_set_persistence", NoneType](builder, get_cb, put_cb)
    else:
        rustls()._rustls_server_config_builder_set_persistence(builder, get_cb, put_cb)
