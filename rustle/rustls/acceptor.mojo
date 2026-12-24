"""Accepting a ClientHello before choosing a server config."""
from rustle.rustls.api import rustls
from rustle.rustls.connection import rustls_connection
from rustle.rustls.io import rustls_io_result, rustls_read_callback, rustls_write_callback
from rustle.rustls.result import rustls_result
from rustle.rustls.server import rustls_server_config
from rustle.rustls.slice import rustls_slice_bytes, rustls_str
from rustle.rustls.types import RUSTLS_LINK_STATIC, MutExternalPointer
from std.ffi import c_size_t, external_call


struct rustls_accepted(Movable):
    """A parsed ClientHello produced by a `rustls_acceptor`.

    It is used to check server name indication (SNI), ALPN protocols,
    signature schemes, and cipher suites. It can be combined with a
    `rustls_server_config` to build a `rustls_connection`.
    """

    pass


struct rustls_accepted_alert(Movable):
    """Represents a TLS alert resulting from accepting a client."""

    pass


struct rustls_acceptor(Movable):
    """A buffer and parser for ClientHello bytes.

    This allows reading ClientHello before choosing a `rustls_server_config`.

    It's useful when the server config will be based on parameters in the
    ClientHello: server name indication (SNI), ALPN protocols, signature
    schemes, and cipher suites.

    In particular, if a server wants to do some potentially expensive work
    to load a certificate for a given hostname, `rustls_acceptor` allows doing
    that asynchronously, as opposed to `rustls_server_config_builder_set_hello_callback()`,
    which doesn't work well for asynchronous I/O.

    The general flow is:

    - `rustls_acceptor_new()`
    - Loop:
      - Read bytes from the network with `rustls_acceptor_read_tls()`.
      - If successful, parse those bytes with `rustls_acceptor_accept()`.
      - If that returns `RUSTLS_RESULT_ACCEPTOR_NOT_READY`, continue.
      - Otherwise, break.
    - If `rustls_acceptor_accept()` returned `RUSTLS_RESULT_OK`:
      - Examine the resulting `rustls_accepted`.
      - Create or select a `rustls_server_config`.
      - Call `rustls_accepted_into_connection()`.
    - Otherwise, there was a problem with the ClientHello data and the
      connection should be rejected.
    """

    pass


def rustls_acceptor_new() -> Optional[MutExternalPointer[rustls_acceptor]]:
    """Create and return a new `rustls_acceptor`.

    Caller owns the pointed-to memory and must eventually free it with
    `rustls_acceptor_free()`.

    Returns:
        A pointer to the `rustls_acceptor`, or `None` if there is none.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_acceptor_new", Optional[MutExternalPointer[rustls_acceptor]]]()
    else:
        return rustls()._rustls_acceptor_new()


def rustls_acceptor_free(acceptor: MutPointer[rustls_acceptor, _]):
    """Free a `rustls_acceptor`.

    Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        acceptor: The `rustls_acceptor` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_acceptor_free", NoneType](acceptor)
    else:
        rustls()._rustls_acceptor_free(acceptor)


def rustls_acceptor_read_tls(
    acceptor: MutPointer[rustls_acceptor, _],
    callback: rustls_read_callback,
    userdata: Optional[MutPointer[NoneType, _]],
    out_n: MutPointer[c_size_t, _],
) -> rustls_io_result:
    """Read some TLS bytes from the network into internal buffers.

    The actual network I/O is performed by `callback`, which you provide.
    Rustls will invoke your callback with a suitable buffer to store the
    read bytes into. You don't have to fill it up, just fill with as many
    bytes as you get in one syscall.

    Args:
        acceptor: The `rustls_acceptor` to read bytes into.
        callback: A function that will perform the actual network I/O.
            It must be valid to call with the given `userdata` parameter until
            this function call returns.
        userdata: An opaque parameter to be passed directly to `callback`.
            Note: this is distinct from the `userdata` parameter set with
            `rustls_connection_set_userdata`.
        out_n: An output parameter that receives the number of bytes read when
            this function returns 0. It is unchanged on error.

    Returns:
        - 0: Success. You should call `rustls_acceptor_accept()` next.
        - Any non-zero value: error.

        This function passes through return values from `callback`. Typically
        `callback` should return an errno value. See `rustls_read_callback()` for
        more details.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_acceptor_read_tls", rustls_io_result](acceptor, callback, userdata, out_n)
    else:
        return rustls()._rustls_acceptor_read_tls(acceptor, callback, userdata, out_n)


def rustls_acceptor_accept(
    acceptor: MutPointer[rustls_acceptor, _],
    out_accepted: MutPointer[Optional[MutExternalPointer[rustls_accepted]], _],
    out_alert: MutPointer[Optional[MutExternalPointer[rustls_accepted_alert]], _],
) -> rustls_result:
    """Parse all TLS bytes read so far.

    If those bytes make up a ClientHello, create a `rustls_accepted` from them.

    **Memory and lifetimes:**

    After this method returns `RUSTLS_RESULT_OK`, `acceptor` is
    still allocated and valid. It needs to be freed regardless of success
    or failure of this function.

    Calling `rustls_acceptor_accept()` multiple times on the same
    `rustls_acceptor` is acceptable from a memory perspective but pointless
    from a protocol perspective.

    The function does not initialize either output pointer. It writes at most one of
    `out_accepted` and `out_alert`. The other retains its original value.

    Args:
        acceptor: The `rustls_acceptor` to access.
        out_accepted: An output parameter. The pointed-to pointer will be set
            to a new `rustls_accepted` only when the function returns
            `RUSTLS_RESULT_OK`. The memory is owned by the caller and must eventually
            be freed with `rustls_accepted_free`.
        out_alert: An output parameter. The pointed-to pointer will be set
            to a new `rustls_accepted_alert` only when a complete ClientHello is rejected.
            `RUSTLS_RESULT_ACCEPTOR_NOT_READY` and earlier errors such as a NULL parameter do not
            write it. The memory is owned by the caller and must eventually
            be freed with `rustls_accepted_alert_free`. The caller should call
            `rustls_accepted_alert_write_tls` to write the alert bytes to the TLS
            connection before freeing the `rustls_accepted_alert`.

    Returns:
        - `RUSTLS_RESULT_OK`: a ClientHello has successfully been parsed.
          A pointer to a newly allocated `rustls_accepted` has been written to
          `*out_accepted`.
        - `RUSTLS_RESULT_ACCEPTOR_NOT_READY`: a full ClientHello has not yet been read.
          Read more TLS bytes to continue.
        - Any other `rustls_result`: the TLS bytes read so far cannot be parsed
          as a ClientHello, and reading additional bytes won't help.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_acceptor_accept", rustls_result](acceptor, out_accepted, out_alert)
    else:
        return rustls()._rustls_acceptor_accept(acceptor, out_accepted, out_alert)


def rustls_accepted_server_name(accepted: ImmPointer[rustls_accepted, _]) -> rustls_str:
    """Get the server name indication (SNI) from the ClientHello.

    Args:
        accepted: The `rustls_accepted` to access.

    Returns:
        A `rustls_str` containing the SNI field.

        The returned value is valid until `rustls_accepted_into_connection` or
        `rustls_accepted_free` is called on the same `accepted`. It is not owned
        by the caller and does not need to be freed.

        This will be a zero-length `rustls_str` in these error cases:

        - The ClientHello did not contain an SNI extension.
        - The SNI contains a NUL byte.
        - The `accepted` parameter was NULL.
        - The `accepted` parameter was already transformed into a connection
          with `rustls_accepted_into_connection`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_accepted_server_name", rustls_str](accepted)
    else:
        return rustls()._rustls_accepted_server_name(accepted)


def rustls_accepted_signature_scheme(accepted: ImmPointer[rustls_accepted, _], i: c_size_t) -> UInt16:
    """Get the i-th entry in the list of signature schemes offered in the ClientHello.

    This is useful in selecting a server certificate when there are multiple
    available for the same server name, for instance when selecting
    between an RSA and an ECDSA certificate.

    [IANA TLS SignatureScheme registry]: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-signaturescheme

    Args:
        accepted: The `rustls_accepted` to access.
        i: Fetch the signature scheme at this offset.

    Returns:
        A TLS Signature Scheme from the [IANA TLS SignatureScheme registry].

        This will be 0 in these cases:

        - `i` is greater than or equal to the number of offered signature schemes.
        - `accepted` is NULL.
        - `rustls_accepted_into_connection` has already been called with `accepted`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_accepted_signature_scheme", UInt16](accepted, i)
    else:
        return rustls()._rustls_accepted_signature_scheme(accepted, i)


def rustls_accepted_cipher_suite(accepted: ImmPointer[rustls_accepted, _], i: c_size_t) -> UInt16:
    """Get the i-th entry in the list of cipher suites offered in the ClientHello.

    [IANA TLS Cipher Suites registry]: https://www.iana.org/assignments/tls-parameters/tls-parameters.xhtml#tls-parameters-4

    Args:
        accepted: The `rustls_accepted` to access.
        i: Fetch the cipher suite at this offset.

    Returns:
        A cipher suite value from the [IANA TLS Cipher Suites registry].

        This will be 0 in these cases:

        - `i` is greater than or equal to the number of offered cipher suites.
        - `accepted` is NULL.
        - `rustls_accepted_into_connection` has already been called with `accepted`.

        Note that 0 is technically a valid cipher suite "TLS_NULL_WITH_NULL_NULL",
        but this library will never support null ciphers.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_accepted_cipher_suite", UInt16](accepted, i)
    else:
        return rustls()._rustls_accepted_cipher_suite(accepted, i)


def rustls_accepted_alpn(accepted: ImmPointer[rustls_accepted, _], i: c_size_t) -> rustls_slice_bytes:
    """Get the i-th entry in the list of ALPN protocols requested in the ClientHello.

    Args:
        accepted: The `rustls_accepted` to access.
        i: Fetch the ALPN value at this offset.

    Returns:
        A `rustls_slice_bytes` containing the i-th ALPN protocol. This may
        contain internal NUL bytes and is not guaranteed to contain valid
        UTF-8.

        This will be a zero-length `rustls_slice_bytes` in these cases:

        - `i` is greater than or equal to the number of offered ALPN protocols.
        - The client did not offer the ALPN extension.
        - The `accepted` parameter was already transformed into a connection
          with `rustls_accepted_into_connection`.

        The returned value is valid until `rustls_accepted_into_connection` or
        `rustls_accepted_free` is called on the same `accepted`. It is not owned
        by the caller and does not need to be freed.

        If you are calling this from Rust, note that the `'static` lifetime
        in the return signature is fake and must not be relied upon.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_accepted_alpn", rustls_slice_bytes](accepted, i)
    else:
        return rustls()._rustls_accepted_alpn(accepted, i)


def rustls_accepted_into_connection(
    accepted: MutPointer[rustls_accepted, _],
    config: ImmPointer[rustls_server_config, _],
    out_conn: MutPointer[Optional[MutExternalPointer[rustls_connection]], _],
    out_alert: MutPointer[Optional[MutExternalPointer[rustls_accepted_alert]], _],
) -> rustls_result:
    """Turn a `rustls_accepted` into a `rustls_connection`, given the provided
    `rustls_server_config`.

    **Memory and lifetimes:**

    In both success and failure cases, this consumes the contents of
    `accepted` but does not free its allocated memory. In either case,
    call `rustls_accepted_free` to avoid a memory leak.

    Calling accessor methods on an `accepted` after consuming it will
    return zero or default values.

    This function does not take ownership of `config`. It does increment
    `config`'s internal reference count, indicating that the
    `rustls_connection` may hold a reference to it until it is done.
    See the documentation for `rustls_connection` for details.

    The function does not initialize either output pointer. It writes at most one of
    `out_conn` and `out_alert`. The other retains its original value.

    Args:
        accepted: The `rustls_accepted` to transform.
        config: The configuration with which to create this connection.
        out_conn: An output parameter. The pointed-to pointer will be set
            to a new `rustls_connection` only when the function returns
            `RUSTLS_RESULT_OK`. The caller owns the connection and must eventually
            free it with `rustls_connection_free`.
        out_alert: An output parameter. The pointed-to pointer will be set
            to a new `rustls_accepted_alert` when constructing the connection fails
            with a TLS error. Earlier errors, such as a NULL parameter, do not write it.
            The memory is owned by the caller and must eventually
            be freed with `rustls_accepted_alert_free`. The caller should call
            `rustls_accepted_alert_write_tls` to write the alert bytes to
            the TLS connection before freeing the `rustls_accepted_alert`.

    Returns:
        - `RUSTLS_RESULT_OK`: The `accepted` parameter was successfully
          transformed into a `rustls_connection`, and `*out_conn` was written to.
        - `RUSTLS_RESULT_ALREADY_USED`: This function was called twice on the
          same `rustls_accepted`.
        - `RUSTLS_RESULT_NULL_PARAMETER`: One of the input parameters was NULL.
        - Any other `rustls_result`: constructing the connection failed and an alert was written
          to `out_alert`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_accepted_into_connection", rustls_result](accepted, config, out_conn, out_alert)
    else:
        return rustls()._rustls_accepted_into_connection(accepted, config, out_conn, out_alert)


def rustls_accepted_free(accepted: MutPointer[rustls_accepted, _]):
    """Free a `rustls_accepted`.

    Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        accepted: The `rustls_accepted` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_accepted_free", NoneType](accepted)
    else:
        rustls()._rustls_accepted_free(accepted)


def rustls_accepted_alert_write_tls(
    accepted_alert: MutPointer[rustls_accepted_alert, _],
    callback: rustls_write_callback,
    userdata: Optional[MutPointer[NoneType, _]],
    out_n: MutPointer[c_size_t, _],
) -> rustls_io_result:
    """Write some TLS bytes (an alert) to the network.

    The actual network I/O is performed by `callback`, which you provide.
    Rustls will invoke your callback with a suitable buffer containing TLS
    bytes to send. You don't have to write them all, just as many as you can
    in one syscall.

    The `userdata` parameter is passed through directly to `callback`. Note that
    this is distinct from the `userdata` parameter set with
    `rustls_connection_set_userdata`.

    On success, returns 0 and writes the number of bytes written to `out_n`.
    On error, returns an errno value passed through from `callback` and leaves
    `out_n` unchanged. See `rustls_write_callback` or rustls's [`AcceptedAlert`]
    for more details.

    [`AcceptedAlert`]: https://docs.rs/rustls/latest/rustls/server/struct.AcceptedAlert.html

    Args:
        accepted_alert: The `rustls_accepted_alert` to use.
        callback: The callback to use.
        userdata: The pointer passed to the callback as its `userdata`, or `None`.
        out_n: OUT: The number of bytes transferred.

    Returns:
        0 on success, or a nonzero error code.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_accepted_alert_write_tls", rustls_io_result](
            accepted_alert, callback, userdata, out_n
        )
    else:
        return rustls()._rustls_accepted_alert_write_tls(accepted_alert, callback, userdata, out_n)


def rustls_accepted_alert_free(accepted_alert: MutPointer[rustls_accepted_alert, _]):
    """Free a `rustls_accepted_alert`.

    Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        accepted_alert: The `rustls_accepted_alert` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_accepted_alert_free", NoneType](accepted_alert)
    else:
        rustls()._rustls_accepted_alert_free(accepted_alert)
