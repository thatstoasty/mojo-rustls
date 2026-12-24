"""Root certificate stores."""
from rustle.rustls.api import rustls
from rustle.rustls.result import rustls_result
from rustle.rustls.types import RUSTLS_LINK_STATIC, ImmExternalPointer, MutExternalPointer
from std.ffi import c_char, c_size_t, external_call


struct rustls_root_cert_store(Movable):
    """A root certificate store.

    See also the rustls documentation for [`RootCertStore`].

    [`RootCertStore`]: https://docs.rs/rustls/latest/rustls/struct.RootCertStore.html
    """

    pass


struct rustls_root_cert_store_builder(Movable):
    """A `rustls_root_cert_store` being constructed.

    A builder can be modified by adding trust anchor root certificates with
    `rustls_root_cert_store_builder_add_pem`. Once you're done adding root certificates,
    call `rustls_root_cert_store_builder_build` to turn it into a `rustls_root_cert_store`.
    This object is not safe for concurrent mutation.
    """

    pass


def rustls_root_cert_store_builder_new() -> Optional[MutExternalPointer[rustls_root_cert_store_builder]]:
    """Create a `rustls_root_cert_store_builder`.

    The caller owns the returned builder and must eventually free it with
    `rustls_root_cert_store_builder_free`, whether or not
    `rustls_root_cert_store_builder_build` is called.

    Returns:
        A pointer to the `rustls_root_cert_store_builder`, or `None` if there is none.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_root_cert_store_builder_new", Optional[MutExternalPointer[rustls_root_cert_store_builder]]
        ]()
    else:
        return rustls()._rustls_root_cert_store_builder_new()


def rustls_root_cert_store_builder_add_pem(
    builder: MutPointer[rustls_root_cert_store_builder, _], pem: ImmPointer[UInt8, _], pem_len: c_size_t, strict: Bool
) -> rustls_result:
    """Add one or more certificates to the root cert store builder using PEM
    encoded data.

    When `strict` is true an error will return a `CertificateParseError`
    result. So will an attempt to parse data that has zero certificates.

    When `strict` is false, unparseable root certificates will be ignored.
    This may be useful on systems that have syntactically invalid root
    certificates.

    This function copies the parsed certificates and does not retain `pem`.

    Args:
        builder: The `rustls_root_cert_store_builder` to use.
        pem: The PEM-encoded certificates.
        pem_len: The length of `pem`, in bytes.
        strict: Whether to fail if any certificate cannot be parsed.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_root_cert_store_builder_add_pem", rustls_result](builder, pem, pem_len, strict)
    else:
        return rustls()._rustls_root_cert_store_builder_add_pem(builder, pem, pem_len, strict)


def rustls_root_cert_store_builder_load_roots_from_file(
    builder: MutPointer[rustls_root_cert_store_builder, _], filename: ImmPointer[c_char, _], strict: Bool
) -> rustls_result:
    """Add one or more certificates to the root cert store builder using PEM
    encoded data read from the named file.

    When `strict` is true an error will return a `CertificateParseError`
    result. So will an attempt to parse data that has zero certificates.

    When `strict` is false, unparseable root certificates will be ignored.
    This may be useful on systems that have syntactically invalid root
    certificates.

    `filename` must be a NUL-terminated UTF-8 string. It is borrowed for the
    duration of the call and is not retained.

    Args:
        builder: The `rustls_root_cert_store_builder` to use.
        filename: The null-terminated path of the PEM file.
        strict: Whether to fail if any certificate cannot be parsed.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_root_cert_store_builder_load_roots_from_file", rustls_result](
            builder, filename, strict
        )
    else:
        return rustls()._rustls_root_cert_store_builder_load_roots_from_file(builder, filename, strict)


def rustls_root_cert_store_builder_build(
    builder: MutPointer[rustls_root_cert_store_builder, _],
    root_cert_store_out: MutPointer[Optional[ImmExternalPointer[rustls_root_cert_store]], _],
) -> rustls_result:
    """Create a new `rustls_root_cert_store` from the builder.

    The builder is consumed and cannot be used again, but must still be freed.

    On success, `root_cert_store_out` receives a new root certificate store. The caller owns
    it and must free it with `rustls_root_cert_store_free` when no longer needed. The store can
    be used in multiple verifier builders.

    Args:
        builder: The `rustls_root_cert_store_builder` to use.
        root_cert_store_out: OUT: The built root certificate store.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_root_cert_store_builder_build", rustls_result](builder, root_cert_store_out)
    else:
        return rustls()._rustls_root_cert_store_builder_build(builder, root_cert_store_out)


def rustls_root_cert_store_builder_free(builder: MutPointer[rustls_root_cert_store_builder, _]):
    """Free a `rustls_root_cert_store_builder` previously returned from
    `rustls_root_cert_store_builder_new`.

    Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        builder: The `rustls_root_cert_store_builder` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_root_cert_store_builder_free", NoneType](builder)
    else:
        rustls()._rustls_root_cert_store_builder_free(builder)


def rustls_root_cert_store_free(store: ImmPointer[rustls_root_cert_store, _]):
    """Free a `rustls_root_cert_store` previously returned from
    `rustls_root_cert_store_builder_build`.

    Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        store: The `rustls_root_cert_store` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_root_cert_store_free", NoneType](store)
    else:
        rustls()._rustls_root_cert_store_free(store)
