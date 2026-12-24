"""Certificates, certified keys and signing keys."""
from rustle.rustls.api import rustls
from rustle.rustls.result import rustls_result
from rustle.rustls.slice import rustls_slice_bytes
from rustle.rustls.types import RUSTLS_LINK_STATIC, FunctionUnavailableError, ImmExternalPointer
from std.ffi import c_size_t, external_call


struct rustls_certificate(Movable):
    """An X.509 certificate, as used in rustls.
    Corresponds to `CertificateDer` in the Rust pki-types API.

    See also the rustls-pki-types documentation for [`CertificateDer`].

    [`CertificateDer`]: https://docs.rs/rustls-pki-types/latest/rustls_pki_types/struct.CertificateDer.html
    """

    pass


struct rustls_certified_key(Movable):
    """The complete chain of certificates to send during a TLS handshake,
    plus a private key that matches the end-entity (leaf) certificate.

    Corresponds to `CertifiedKey` in the Rust API.

    See also the rustls documentation for [`CertifiedKey`].

    [`CertifiedKey`]: https://docs.rs/rustls/latest/rustls/sign/struct.CertifiedKey.html
    """

    pass


struct rustls_signing_key(Movable):
    """A signing key that can be used to construct a certified key."""

    pass


def rustls_certificate_get_der(
    cert: ImmPointer[rustls_certificate, _],
    out_der_data: MutPointer[Optional[ImmExternalPointer[UInt8]], _],
    out_der_len: MutPointer[c_size_t, _],
) -> rustls_result:
    """Get the certificate's DER data.

    On success, `out_der_data` receives a borrowed pointer and `out_der_len` receives its length.
    The data remains owned by `cert` and is valid only as long as `cert`. The caller must not
    modify or free it.

    On error, the output parameters are unchanged.

    Args:
        cert: The `rustls_certificate` to use.
        out_der_data: OUT: The start of the DER data.
        out_der_len: OUT: The length of the DER data, in bytes.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_certificate_get_der", rustls_result](cert, out_der_data, out_der_len)
    else:
        return rustls()._rustls_certificate_get_der(cert, out_der_data, out_der_len)


def rustls_certified_key_build(
    cert_chain: ImmPointer[UInt8, _],
    cert_chain_len: c_size_t,
    private_key: ImmPointer[UInt8, _],
    private_key_len: c_size_t,
    certified_key_out: MutPointer[Optional[ImmExternalPointer[rustls_certified_key]], _],
) raises FunctionUnavailableError -> rustls_result:
    """Build a `rustls_certified_key` from a certificate chain and a private key
    and the default process-wide crypto provider.

    `cert_chain` must point to a buffer of `cert_chain_len` bytes, containing
    a series of PEM-encoded certificates, with the end-entity (leaf)
    certificate first.

    `private_key` must point to a buffer of `private_key_len` bytes, containing
    a PEM-encoded private key in either PKCS#1, PKCS#8, or SEC1 format when
    using `aws-lc-rs` as the crypto provider. Supported formats may vary by
    provider.

    On success, this writes a pointer to the newly created
    `rustls_certified_key` in `certified_key_out`. That pointer must later
    be freed with `rustls_certified_key_free` to avoid memory leaks. Note that
    internally, this is an atomically reference-counted pointer, so even after
    the original caller has called `rustls_certified_key_free`, other objects
    may retain a pointer to the object. The memory will be freed when all
    references are gone.

    This function does not take ownership of any of its input pointers. It
    parses the pointed-to data and makes a copy of the result. You may
    free the `cert_chain` and `private_key` buffers after calling it.

    `certified_key_out` is unchanged if the function returns an error.

    Typically, you will build a `rustls_certified_key`, use it to create a
    `rustls_server_config` (which increments the reference count), and then
    immediately call `rustls_certified_key_free`. That leaves the
    `rustls_server_config` in possession of the sole reference, so the
    `rustls_certified_key`'s memory will automatically be released when
    the `rustls_server_config` is freed.

    Deprecated: use `rustls_crypto_provider_load_key()` and `rustls_certified_key_build_with_signing_key()`.

    Args:
        cert_chain: The PEM-encoded certificate chain, end-entity certificate first.
        cert_chain_len: The length of `cert_chain`, in bytes.
        private_key: The PEM-encoded private key.
        private_key_len: The length of `private_key`, in bytes.
        certified_key_out: OUT: The new certified key.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_certified_key_build`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_certified_key_build", rustls_result](
            cert_chain, cert_chain_len, private_key, private_key_len, certified_key_out
        )
    else:
        guard case .some(func) = rustls()._rustls_certified_key_build else:
            raise FunctionUnavailableError("rustls_certified_key_build")
        return func(cert_chain, cert_chain_len, private_key, private_key_len, certified_key_out)


def rustls_certified_key_build_with_signing_key(
    cert_chain: ImmPointer[UInt8, _],
    cert_chain_len: c_size_t,
    signing_key: MutPointer[rustls_signing_key, _],
    certified_key_out: MutPointer[Optional[ImmExternalPointer[rustls_certified_key]], _],
) -> rustls_result:
    """Build a `rustls_certified_key` from a certificate chain and a
    `rustls_signing_key`.

    `cert_chain` must point to a buffer of `cert_chain_len` bytes, containing
    a series of PEM-encoded certificates, with the end-entity (leaf)
    certificate first.

    `signing_key` must point to a `rustls_signing_key` loaded using a
    `rustls_crypto_provider` and `rustls_crypto_provider_load_key()`.

    On success, this writes a pointer to the newly created
    `rustls_certified_key` in `certified_key_out`. That pointer must later
    be freed with `rustls_certified_key_free` to avoid memory leaks. Note that
    internally, this is an atomically reference-counted pointer, so even after
    the original caller has called `rustls_certified_key_free`, other objects
    may retain a pointer to the object. The memory will be freed when all
    references are gone.

    This function copies the `cert_chain` data and does not take ownership of
    that buffer. Once the `cert_chain` pointer has been validated, the function
    takes ownership of `signing_key`, including when a later operation returns
    an error. The caller must not use or free the signing key afterward. If
    `cert_chain` is NULL, the function returns `RUSTLS_RESULT_NULL_PARAMETER`
    without consuming `signing_key`.

    `certified_key_out` is unchanged if the function returns an error.

    Typically, you will build a `rustls_certified_key`, use it to create a
    `rustls_server_config` (which increments the reference count), and then
    immediately call `rustls_certified_key_free`. That leaves the
    `rustls_server_config` in possession of the sole reference, so the
    `rustls_certified_key`'s memory will automatically be released when
    the `rustls_server_config` is freed.

    Args:
        cert_chain: The PEM-encoded certificate chain, end-entity certificate first.
        cert_chain_len: The length of `cert_chain`, in bytes.
        signing_key: The `rustls_signing_key` to use. This call takes ownership of it.
        certified_key_out: OUT: The new certified key.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_certified_key_build_with_signing_key", rustls_result](
            cert_chain, cert_chain_len, signing_key, certified_key_out
        )
    else:
        return rustls()._rustls_certified_key_build_with_signing_key(
            cert_chain, cert_chain_len, signing_key, certified_key_out
        )


def rustls_certified_key_get_certificate(
    certified_key: ImmPointer[rustls_certified_key, _], i: c_size_t
) -> Optional[ImmExternalPointer[rustls_certificate]]:
    """Return the i-th `rustls_certificate` in the `rustls_certified_key`.

    0 gives the end-entity certificate. 1 and higher give certificates from the chain.

    Indexes higher than the last available certificate return NULL.

    The returned certificate is valid until the `rustls_certified_key` is freed.

    Args:
        certified_key: The `rustls_certified_key` to use.
        i: The zero-based index to look up.

    Returns:
        A pointer to the `rustls_certificate`, or `None` if there is none.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_certified_key_get_certificate", Optional[ImmExternalPointer[rustls_certificate]]](
            certified_key, i
        )
    else:
        return rustls()._rustls_certified_key_get_certificate(certified_key, i)


def rustls_certified_key_clone_with_ocsp(
    certified_key: ImmPointer[rustls_certified_key, _],
    ocsp_response: Optional[ImmPointer[rustls_slice_bytes, _]],
    cloned_key_out: MutPointer[Optional[ImmExternalPointer[rustls_certified_key]], _],
) -> rustls_result:
    """Create a copy of the `rustls_certified_key` with the given OCSP response data
    as DER encoded bytes.

    The OCSP response may be given as NULL to clear any possibly present OCSP
    data from the cloned key.

    The function copies `ocsp_response` and does not take ownership of either input.
    On success, `cloned_key_out` receives an independently owned key that the caller must
    free with `rustls_certified_key_free`. On error, `cloned_key_out` is unchanged.

    Args:
        certified_key: The `rustls_certified_key` to use.
        ocsp_response: The OCSP response, or `None` to clear any present one.
        cloned_key_out: OUT: The cloned certified key.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_certified_key_clone_with_ocsp", rustls_result](
            certified_key, ocsp_response, cloned_key_out
        )
    else:
        return rustls()._rustls_certified_key_clone_with_ocsp(certified_key, ocsp_response, cloned_key_out)


def rustls_certified_key_keys_match(key: ImmPointer[rustls_certified_key, _]) -> rustls_result:
    """Verify the consistency of this `rustls_certified_key`'s public and private keys.

    This is done by performing a comparison of subject public key information (SPKI) bytes
    between the certificate and private key.

    If the private key matches the certificate this function returns `RUSTLS_RESULT_OK`,
    otherwise an error `rustls_result` is returned.

    Args:
        key: The `rustls_certified_key` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_certified_key_keys_match", rustls_result](key)
    else:
        return rustls()._rustls_certified_key_keys_match(key)


def rustls_certified_key_free(key: ImmPointer[rustls_certified_key, _]):
    """Release the caller's reference to a `rustls_certified_key`.

    Other objects may still hold internal references to the atomically reference-counted
    Rust object. Regardless, the caller must not use `key` after this function returns.

    Calling with NULL is fine. Must not be called twice with the same value.

    Args:
        key: The `rustls_certified_key` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_certified_key_free", NoneType](key)
    else:
        rustls()._rustls_certified_key_free(key)


def rustls_signing_key_free(signing_key: MutPointer[rustls_signing_key, _]):
    """Frees the `rustls_signing_key`. This is safe to call with a `NULL` argument, but
    must not be called twice with the same value.

    Args:
        signing_key: The `rustls_signing_key` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_signing_key_free", NoneType](signing_key)
    else:
        rustls()._rustls_signing_key_free(signing_key)
