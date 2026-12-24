"""TLS connections."""
from rustle.rustls.api import rustls
from rustle.rustls.certificate import rustls_certificate
from rustle.rustls.io import (
    rustls_io_result,
    rustls_read_callback,
    rustls_write_callback,
    rustls_write_vectored_callback,
)
from rustle.rustls.log import rustls_log_callback
from rustle.rustls.result import rustls_result
from rustle.rustls.slice import rustls_str
from rustle.rustls.types import RUSTLS_LINK_STATIC, FunctionUnavailableError, ImmExternalPointer
from std.ffi import c_size_t, c_uint, external_call


comptime rustls_handshake_kind = c_uint
"""Describes which sort of handshake happened."""


comptime RUSTLS_HANDSHAKE_KIND_UNKNOWN: rustls_handshake_kind = 0
"""Handshake Kind: Unknown."""
comptime RUSTLS_HANDSHAKE_KIND_FULL: rustls_handshake_kind = 1
"""Handshake Kind: Full."""
comptime RUSTLS_HANDSHAKE_KIND_FULL_WITH_HELLO_RETRY_REQUEST: rustls_handshake_kind = 2
"""Handshake Kind: Full with hello retry request."""
comptime RUSTLS_HANDSHAKE_KIND_RESUMED: rustls_handshake_kind = 3
"""Handshake Kind: Resumed."""


struct rustls_connection(Movable):
    """A C representation of a Rustls `Connection`."""

    pass


def rustls_connection_set_userdata(conn: MutPointer[rustls_connection, _], userdata: Optional[MutPointer[NoneType, _]]):
    """Set the userdata pointer associated with this connection. This will be passed
    to any callbacks invoked by the connection, if you've set up callbacks in the config.

    The pointed-to data must remain valid until the userdata is replaced or the connection
    is freed. Rustls does not take ownership of the data and will not free it.

    Args:
        conn: The `rustls_connection` to use.
        userdata: The pointer passed to the connection's callbacks, or `None`.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_connection_set_userdata", NoneType](conn, userdata)
    else:
        rustls()._rustls_connection_set_userdata(conn, userdata)


def rustls_connection_set_log_callback(conn: MutPointer[rustls_connection, _], cb: rustls_log_callback):
    """Set the logging callback for this connection. The log callback will be invoked
    with the userdata parameter previously set by `rustls_connection_set_userdata`, or
    NULL if no userdata was set.

    Args:
        conn: The `rustls_connection` to use.
        cb: The callback to use.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_connection_set_log_callback", NoneType](conn, cb)
    else:
        rustls()._rustls_connection_set_log_callback(conn, cb)


def rustls_connection_read_tls(
    conn: MutPointer[rustls_connection, _],
    callback: rustls_read_callback,
    userdata: Optional[MutPointer[NoneType, _]],
    out_n: MutPointer[c_size_t, _],
) -> rustls_io_result:
    """Read some TLS bytes from the network into internal buffers. The actual network
    I/O is performed by `callback`, which you provide. Rustls will invoke your
    callback with a suitable buffer to store the read bytes into. You don't have
    to fill it up, just fill with as many bytes as you get in one syscall.
    The `userdata` parameter is passed through directly to `callback`. Note that
    this is distinct from the `userdata` parameter set with
    `rustls_connection_set_userdata`.

    On success, returns 0 and writes the number of bytes read to `out_n`. On error, returns
    an errno value passed through from `callback` and leaves `out_n` unchanged. See
    `rustls_read_callback` for more details.

    See also the rustls documentation for [`Connection::read_tls`].

    [`Connection::read_tls`]: https://docs.rs/rustls/latest/rustls/enum.Connection.html#method.read_tls

    Args:
        conn: The `rustls_connection` to use.
        callback: The callback to use.
        userdata: The pointer passed to the callback as its `userdata`, or `None`.
        out_n: OUT: The number of bytes transferred.

    Returns:
        0 on success, or a nonzero error code.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_read_tls", rustls_io_result](conn, callback, userdata, out_n)
    else:
        return rustls()._rustls_connection_read_tls(conn, callback, userdata, out_n)


def rustls_connection_write_tls(
    conn: MutPointer[rustls_connection, _],
    callback: rustls_write_callback,
    userdata: Optional[MutPointer[NoneType, _]],
    out_n: MutPointer[c_size_t, _],
) -> rustls_io_result:
    """Write some TLS bytes to the network. The actual network I/O is performed by
    `callback`, which you provide. Rustls will invoke your callback with a
    suitable buffer containing TLS bytes to send. You don't have to write them
    all, just as many as you can in one syscall.
    The `userdata` parameter is passed through directly to `callback`. Note that
    this is distinct from the `userdata` parameter set with
    `rustls_connection_set_userdata`.

    On success, returns 0 and writes the number of bytes written to `out_n`. On error,
    returns an errno value passed through from `callback` and leaves `out_n` unchanged.
    See `rustls_write_callback` for more details.

    See also the rustls documentation for [`Connection::write_tls`].

    [`Connection::write_tls`]: https://docs.rs/rustls/latest/rustls/enum.Connection.html#method.write_tls

    Args:
        conn: The `rustls_connection` to use.
        callback: The callback to use.
        userdata: The pointer passed to the callback as its `userdata`, or `None`.
        out_n: OUT: The number of bytes transferred.

    Returns:
        0 on success, or a nonzero error code.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_write_tls", rustls_io_result](conn, callback, userdata, out_n)
    else:
        return rustls()._rustls_connection_write_tls(conn, callback, userdata, out_n)


def rustls_connection_write_tls_vectored(
    conn: MutPointer[rustls_connection, _],
    callback: rustls_write_vectored_callback,
    userdata: Optional[MutPointer[NoneType, _]],
    out_n: MutPointer[c_size_t, _],
) -> rustls_io_result:
    """Write all available TLS bytes to the network. The actual network I/O is performed by
    `callback`, which you provide. Rustls will invoke your callback with an array
    of `rustls_slice_bytes`, each containing a buffer with TLS bytes to send.
    You don't have to write them all, just as many as you are willing.
    The `userdata` parameter is passed through directly to `callback`. Note that
    this is distinct from the `userdata` parameter set with
    `rustls_connection_set_userdata`.

    On success, returns 0 and writes the number of bytes written to `out_n`. On error,
    returns an errno value passed through from `callback` and leaves `out_n` unchanged.
    See `rustls_write_vectored_callback` for more details.

    See also the rustls documentation for [`Writer::write_vectored`].

    [`Writer::write_vectored`]: https://docs.rs/rustls/latest/rustls/struct.Writer.html#method.write_vectored

    Args:
        conn: The `rustls_connection` to use.
        callback: The callback to use.
        userdata: The pointer passed to the callback as its `userdata`, or `None`.
        out_n: OUT: The number of bytes transferred.

    Returns:
        0 on success, or a nonzero error code.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_write_tls_vectored", rustls_io_result](conn, callback, userdata, out_n)
    else:
        return rustls()._rustls_connection_write_tls_vectored(conn, callback, userdata, out_n)


def rustls_connection_process_new_packets(conn: MutPointer[rustls_connection, _]) -> rustls_result:
    """Decrypt any available ciphertext from the internal buffer and put it
    into the internal plaintext buffer, potentially making bytes available
    for `rustls_connection_read()`.

    See also the rustls documentation for [`Connection::process_new_packets`].

    [`Connection::process_new_packets`]: https://docs.rs/rustls/latest/rustls/enum.Connection.html#method.process_new_packets

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_process_new_packets", rustls_result](conn)
    else:
        return rustls()._rustls_connection_process_new_packets(conn)


def rustls_connection_wants_read(conn: ImmPointer[rustls_connection, _]) -> Bool:
    """See also the rustls documentation for [`CommonState::wants_read`].

    [`CommonState::wants_read`]: https://docs.rs/rustls/latest/rustls/struct.CommonState.html#method.wants_read

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        Whether the connection wants to read TLS data.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_wants_read", Bool](conn)
    else:
        return rustls()._rustls_connection_wants_read(conn)


def rustls_connection_wants_write(conn: ImmPointer[rustls_connection, _]) -> Bool:
    """See also the rustls documentation for [`CommonState::wants_write`].

    [`CommonState::wants_write`]: https://docs.rs/rustls/latest/rustls/struct.CommonState.html#method.wants_write

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        Whether the connection has TLS data to write.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_wants_write", Bool](conn)
    else:
        return rustls()._rustls_connection_wants_write(conn)


def rustls_connection_is_handshaking(conn: ImmPointer[rustls_connection, _]) -> Bool:
    """Returns true if the connection is currently performing the TLS handshake.

    Note: This may return `false` while there are still handshake packets waiting
    to be extracted and transmitted with `rustls_connection_write_tls()`.

    See also the rustls documentation for [`CommonState::is_handshaking`].

    [`CommonState::is_handshaking`]: https://docs.rs/rustls/latest/rustls/struct.CommonState.html#method.is_handshaking

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        Whether the handshake is still in progress.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_is_handshaking", Bool](conn)
    else:
        return rustls()._rustls_connection_is_handshaking(conn)


def rustls_connection_handshake_kind(conn: ImmPointer[rustls_connection, _]) -> rustls_handshake_kind:
    """Returns a `rustls_handshake_kind` describing the `rustls_connection`.

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        The `RUSTLS_HANDSHAKE_KIND_*` value.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_handshake_kind", rustls_handshake_kind](conn)
    else:
        return rustls()._rustls_connection_handshake_kind(conn)


def rustls_connection_set_buffer_limit(conn: MutPointer[rustls_connection, _], n: c_size_t):
    """Sets a limit on the internal buffers used to buffer unsent plaintext (prior
    to completing the TLS handshake) and unsent TLS records. By default, there
    is no limit. The limit can be set at any time, even if the current buffer
    use is higher.

    See also the rustls documentation for [`Connection::set_buffer_limit`].

    [`Connection::set_buffer_limit`]: https://docs.rs/rustls/latest/rustls/enum.Connection.html#method.set_buffer_limit

    Args:
        conn: The `rustls_connection` to use.
        n: The limit, in bytes.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_connection_set_buffer_limit", NoneType](conn, n)
    else:
        rustls()._rustls_connection_set_buffer_limit(conn, n)


def rustls_connection_send_close_notify(conn: MutPointer[rustls_connection, _]):
    """Queues a close_notify alert to be sent by the next call to
    `rustls_connection_write_tls()`.

    See also the rustls documentation for [`Connection::send_close_notify`].

    [`Connection::send_close_notify`]: https://docs.rs/rustls/latest/rustls/enum.Connection.html#method.send_close_notify

    Args:
        conn: The `rustls_connection` to use.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_connection_send_close_notify", NoneType](conn)
    else:
        rustls()._rustls_connection_send_close_notify(conn)


def rustls_connection_refresh_traffic_keys(conn: MutPointer[rustls_connection, _]) -> rustls_result:
    """Queues a TLS1.3 key_update message to refresh a connection’s keys.

    Rustls internally manages key updates as required and so this function should
    seldom be used. See the rustls documentation for
    [`ConnectionCommon::refresh_traffic_keys`] for important caveats and suggestions
    on occasions that merit its use.

    [`ConnectionCommon::refresh_traffic_keys`]: https://docs.rs/rustls/latest/rustls/struct.ConnectionCommon.html#method.refresh_traffic_keys

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_refresh_traffic_keys", rustls_result](conn)
    else:
        return rustls()._rustls_connection_refresh_traffic_keys(conn)


def rustls_connection_get_peer_certificate(
    conn: ImmPointer[rustls_connection, _], i: c_size_t
) -> Optional[ImmExternalPointer[rustls_certificate]]:
    """Return the i-th certificate provided by the peer.
    Index 0 is the end entity certificate. Higher indexes are certificates
    in the chain. Requesting an out-of-range index returns NULL.

    The returned pointer is valid until the next mutating function call
    affecting the connection. A mutating function call is one where the first
    argument is a mutable pointer to `rustls_connection` (as opposed to a const
    pointer).

    See also the rustls documentation for [`Connection::peer_certificates`].

    [`Connection::peer_certificates`]: https://docs.rs/rustls/latest/rustls/enum.Connection.html#method.peer_certificates

    Args:
        conn: The `rustls_connection` to use.
        i: The zero-based index to look up.

    Returns:
        A pointer to the `rustls_certificate`, or `None` if there is none.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_connection_get_peer_certificate", Optional[ImmExternalPointer[rustls_certificate]]
        ](conn, i)
    else:
        return rustls()._rustls_connection_get_peer_certificate(conn, i)


def rustls_connection_get_alpn_protocol(
    conn: ImmPointer[rustls_connection, _],
    protocol_out: MutPointer[Optional[ImmExternalPointer[UInt8]], _],
    protocol_out_len: MutPointer[c_size_t, _],
):
    """Get the ALPN protocol that was negotiated, if any. Stores a pointer to a
    borrowed buffer of bytes, and that buffer's length, in the output parameters.
    If the connection is still handshaking, or no ALPN protocol was negotiated,
    stores NULL and 0 in the output parameters.

    The borrowed buffer is owned by the connection and is valid until the next
    mutating function call affecting the connection. A mutating function call
    is one where the first argument is a mutable pointer to
    `rustls_connection` (as opposed to a const pointer).
    The caller must not modify or free the borrowed buffer.

    If `conn` or either output parameter is NULL, both output values are unchanged.
    Protocol identifiers are listed in the [IANA TLS Parameters registry]. See
    also the rustls documentation for [`Connection::alpn_protocol`].

    [IANA TLS Parameters registry]: https://www.iana.org/assignments/tls-parameters/
    [`Connection::alpn_protocol`]: https://docs.rs/rustls/latest/rustls/enum.Connection.html#method.alpn_protocol

    Args:
        conn: The `rustls_connection` to use.
        protocol_out: OUT: The start of the negotiated protocol name, or `None`.
        protocol_out_len: OUT: The length of the protocol name, in bytes.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_connection_get_alpn_protocol", NoneType](conn, protocol_out, protocol_out_len)
    else:
        rustls()._rustls_connection_get_alpn_protocol(conn, protocol_out, protocol_out_len)


def rustls_connection_get_protocol_version(conn: ImmPointer[rustls_connection, _]) -> UInt16:
    """Return the TLS protocol version that has been negotiated. Before this
    has been decided during the handshake, this will return 0. Otherwise,
    the u16 version number as defined in the relevant RFC is returned.

    See also the rustls documentation for [`Connection::protocol_version`] and
    [`ProtocolVersion`].

    [`Connection::protocol_version`]: https://docs.rs/rustls/latest/rustls/enum.Connection.html#method.protocol_version
    [`ProtocolVersion`]: https://docs.rs/rustls/latest/rustls/internal/msgs/enums/enum.ProtocolVersion.html

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        The protocol version, or 0 if it is not negotiated yet.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_get_protocol_version", UInt16](conn)
    else:
        return rustls()._rustls_connection_get_protocol_version(conn)


def rustls_connection_get_negotiated_ciphersuite(conn: ImmPointer[rustls_connection, _]) -> UInt16:
    """Retrieves the [IANA registered cipher suite identifier] agreed with the peer.

    This returns `TLS_NULL_WITH_NULL_NULL` (0x0000) until the ciphersuite is agreed.

    [IANA registered cipher suite identifier]: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        The IANA number of the cipher suite, or 0 if it is not negotiated yet.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_get_negotiated_ciphersuite", UInt16](conn)
    else:
        return rustls()._rustls_connection_get_negotiated_ciphersuite(conn)


def rustls_connection_get_negotiated_ciphersuite_name(conn: ImmPointer[rustls_connection, _]) -> rustls_str:
    """Retrieves the cipher suite name agreed with the peer.

    This returns "" until the ciphersuite is agreed.

    The lifetime of the `rustls_str` is the lifetime of the program, it does not
    need to be freed.

    See also the rustls documentation for [`Connection::negotiated_cipher_suite`].

    [`Connection::negotiated_cipher_suite`]: https://docs.rs/rustls/latest/rustls/enum.Connection.html#method.negotiated_cipher_suite

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        The name of the cipher suite, or an empty string if it is not negotiated yet.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_get_negotiated_ciphersuite_name", rustls_str](conn)
    else:
        return rustls()._rustls_connection_get_negotiated_ciphersuite_name(conn)


def rustls_connection_get_negotiated_key_exchange_group(conn: ImmPointer[rustls_connection, _]) -> UInt16:
    """Retrieves the [IANA registered supported group identifier] agreed with the peer.

    This returns Reserved (0x0000) until the key exchange group is agreed.

    [IANA registered supported group identifier]: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-8

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        The IANA number of the group, or 0 if it is not negotiated yet.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_get_negotiated_key_exchange_group", UInt16](conn)
    else:
        return rustls()._rustls_connection_get_negotiated_key_exchange_group(conn)


def rustls_connection_get_negotiated_key_exchange_group_name(conn: ImmPointer[rustls_connection, _]) -> rustls_str:
    """Retrieves the key exchange group name agreed with the peer.

    This returns "" until the key exchange group is agreed.

    The lifetime of the `rustls_str` is the lifetime of the program, it does not
    need to be freed.

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        The name of the group, or an empty string if it is not negotiated yet.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_get_negotiated_key_exchange_group_name", rustls_str](conn)
    else:
        return rustls()._rustls_connection_get_negotiated_key_exchange_group_name(conn)


def rustls_connection_get_tls13_tickets_received(conn: ImmPointer[rustls_connection, _]) -> UInt32:
    """Retrieves the number of TLS 1.3 tickets that have been received by a client connection.

    This returns 0 if the `conn` is `NULL`, or a server connection.

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        The number of tickets received.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_get_tls13_tickets_received", UInt32](conn)
    else:
        return rustls()._rustls_connection_get_tls13_tickets_received(conn)


def rustls_connection_write(
    conn: MutPointer[rustls_connection, _], buf: ImmPointer[UInt8, _], count: c_size_t, out_n: MutPointer[c_size_t, _]
) -> rustls_result:
    """Write up to `count` plaintext bytes from `buf` into the `rustls_connection`.
    This will increase the number of output bytes available to
    `rustls_connection_write_tls`.
    On success, store the number of bytes actually written in `*out_n`
    (this may be less than `count`).

    This function borrows `buf` for the duration of the call and does not retain it.
    On error, `out_n` is unchanged.

    See also the rustls documentation for [`Writer::write`].

    [`Writer::write`]: https://docs.rs/rustls/latest/rustls/struct.Writer.html#method.write

    Args:
        conn: The `rustls_connection` to use.
        buf: The plaintext to send.
        count: The size of `buf`, in bytes.
        out_n: OUT: The number of bytes transferred.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_write", rustls_result](conn, buf, count, out_n)
    else:
        return rustls()._rustls_connection_write(conn, buf, count, out_n)


def rustls_connection_read(
    conn: MutPointer[rustls_connection, _], buf: MutPointer[UInt8, _], count: c_size_t, out_n: MutPointer[c_size_t, _]
) -> rustls_result:
    """Read up to `count` plaintext bytes from the `rustls_connection` into `buf`.
    On success, store the number of bytes read in `*out_n` (this may be less
    than `count`). A success with `*out_n` set to 0 means "all bytes currently
    available have been read, but more bytes may become available after
    subsequent calls to `rustls_connection_read_tls` and
    `rustls_connection_process_new_packets`.

    Subtle note: Even though this function only writes to `buf` and does not
    read from it, the memory in `buf` must be initialized before the call (for
    Rust-internal reasons). Initializing a buffer once and then using it
    multiple times without zeroizing before each call is fine.

    The function does not retain `buf`. On error, `out_n` is unchanged.

    See also the rustls documentation for [`Reader::read`].

    [`Reader::read`]: https://docs.rs/rustls/latest/rustls/struct.Reader.html#method.read

    Args:
        conn: The `rustls_connection` to use.
        buf: The buffer to store plaintext in.
        count: The size of `buf`, in bytes.
        out_n: OUT: The number of bytes transferred.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_read", rustls_result](conn, buf, count, out_n)
    else:
        return rustls()._rustls_connection_read(conn, buf, count, out_n)


def rustls_connection_read_2(
    conn: MutPointer[rustls_connection, _], buf: MutPointer[UInt8, _], count: c_size_t, out_n: MutPointer[c_size_t, _]
) raises FunctionUnavailableError -> rustls_result:
    """Read up to `count` plaintext bytes from the `rustls_connection` into `buf`.
    On success, store the number of bytes read in `*out_n` (this may be less
    than `count`). A success with `*out_n` set to 0 means "all bytes currently
    available have been read, but more bytes may become available after
    subsequent calls to `rustls_connection_read_tls` and
    `rustls_connection_process_new_packets`.

    This experimental API is only available when using a nightly Rust compiler
    and enabling the `read_buf` Cargo feature. It will be deprecated and later
    removed in future versions.

    Unlike with `rustls_connection_read`, this function may be called with `buf`
    pointing to an uninitialized memory buffer.

    The function does not retain `buf`. On error, `out_n` is unchanged.

    Args:
        conn: The `rustls_connection` to use.
        buf: The buffer to store plaintext in. It may be uninitialized.
        count: The size of `buf`, in bytes.
        out_n: OUT: The number of bytes transferred.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_connection_read_2`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_read_2", rustls_result](conn, buf, count, out_n)
    else:
        guard case .some(func) = rustls()._rustls_connection_read_2 else:
            raise FunctionUnavailableError("rustls_connection_read_2")
        return func(conn, buf, count, out_n)


def rustls_connection_fips(conn: ImmPointer[rustls_connection, _]) -> Bool:
    """Returns true if the `rustls_connection` was made with a `rustls_client_config`
    or `rustls_server_config` that is FIPS compatible.

    This is different from `rustls_crypto_provider_fips` which is concerned
    only with cryptography, whereas this also covers TLS-level configuration that NIST
    recommends, as well as ECH HPKE suites if applicable.

    Args:
        conn: The `rustls_connection` to use.

    Returns:
        Whether it is FIPS compatible.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_connection_fips", Bool](conn)
    else:
        return rustls()._rustls_connection_fips(conn)


def rustls_connection_free(conn: MutPointer[rustls_connection, _]):
    """Free a `rustls_connection`. Calling with NULL is fine.
    Must not be called twice with the same value.

    Args:
        conn: The `rustls_connection` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_connection_free", NoneType](conn)
    else:
        rustls()._rustls_connection_free(conn)


def rustls_handshake_kind_str(kind: rustls_handshake_kind) -> rustls_str:
    """Convert a `rustls_handshake_kind` to a string with a friendly description of the kind
    of handshake.

    The returned `rustls_str` has a static lifetime equal to that of the program and does
    not need to be manually freed.

    Args:
        kind: The `RUSTLS_HANDSHAKE_KIND_*` value.

    Returns:
        The name of the handshake kind.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_handshake_kind_str", rustls_str](kind)
    else:
        return rustls()._rustls_handshake_kind_str(kind)
