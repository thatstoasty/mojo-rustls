"""Crypto providers and HPKE."""
from rustle.rustls.api import rustls
from rustle.rustls.certificate import rustls_signing_key
from rustle.rustls.ciphersuite import rustls_supported_ciphersuite
from rustle.rustls.result import rustls_result
from rustle.rustls.types import RUSTLS_LINK_STATIC, FunctionUnavailableError, ImmExternalPointer, MutExternalPointer
from std.ffi import c_size_t, external_call


struct rustls_crypto_provider(Movable):
    """A C representation of a Rustls
    [`CryptoProvider`](https://docs.rs/rustls/latest/rustls/crypto/struct.CryptoProvider.html).
    """

    pass


struct rustls_crypto_provider_builder(Movable):
    """A `rustls_crypto_provider` builder."""

    pass


struct rustls_hpke(Movable):
    """A collection of supported Hybrid Public Key Encryption (HPKE) suites.

    `rustls_hpke` can be provided to `rustls_client_config_builder_enable_ech` and
    `rustls_client_config_builder_enable_ech_grease()` to customize a
    `rustls_client_config_builder` to use Encrypted Client Hello (ECH).
    """

    pass


def rustls_crypto_provider_builder_new_from_default(
    builder_out: MutPointer[Optional[MutExternalPointer[rustls_crypto_provider_builder]], _]
) raises FunctionUnavailableError -> rustls_result:
    """Constructs a new `rustls_crypto_provider_builder` using the process-wide default crypto
    provider as the base crypto provider to be customized.

    When this function returns `RUSTLS_RESULT_OK`, a pointer to the
    `rustls_crypto_provider_builder` is written to `builder_out`. It returns
    `RUSTLS_RESULT_NO_DEFAULT_CRYPTO_PROVIDER` if no provider has been registered and
    the crate features do not select a single built-in provider.

    The caller owns the returned `rustls_crypto_provider_builder` and must free it using
    `rustls_crypto_provider_builder_free`.

    On error, `builder_out` is unchanged.

    Deprecated: use `rustls_crypto_provider_builder_new_with_base()`.

    Args:
        builder_out: OUT: The new builder.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_crypto_provider_builder_new_from_default`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_crypto_provider_builder_new_from_default", rustls_result](builder_out)
    else:
        guard case .some(func) = rustls()._rustls_crypto_provider_builder_new_from_default else:
            raise FunctionUnavailableError("rustls_crypto_provider_builder_new_from_default")
        return func(builder_out)


def rustls_crypto_provider_builder_new_with_base(
    base: ImmPointer[rustls_crypto_provider, _]
) -> Optional[MutExternalPointer[rustls_crypto_provider_builder]]:
    """Constructs a new `rustls_crypto_provider_builder` using the given `rustls_crypto_provider`
    as the base crypto provider to be customized.

    The caller owns the returned `rustls_crypto_provider_builder` and must free it using
    `rustls_crypto_provider_builder_free`.

    This function does not take ownership of `base`. The builder retains its own
    reference.

    Customize the cipher suites with `rustls_crypto_provider_builder_set_cipher_suites`,
    then call `rustls_crypto_provider_builder_build` and pass the resulting provider
    to the config and verifier builders.

    Args:
        base: The crypto provider to start from.

    Returns:
        A pointer to the `rustls_crypto_provider_builder`, or `None` if there is none.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_crypto_provider_builder_new_with_base", Optional[MutExternalPointer[rustls_crypto_provider_builder]]
        ](base)
    else:
        return rustls()._rustls_crypto_provider_builder_new_with_base(base)


def rustls_crypto_provider_builder_set_cipher_suites(
    builder: MutPointer[rustls_crypto_provider_builder, _],
    cipher_suites: ImmPointer[ImmExternalPointer[rustls_supported_ciphersuite], _],
    cipher_suites_len: c_size_t,
) -> rustls_result:
    """Customize the supported ciphersuites of the `rustls_crypto_provider_builder`.

    Returns an error if the builder has already been built. Overwrites any previously
    set ciphersuites.

    Args:
        builder: The `rustls_crypto_provider_builder` to use.
        cipher_suites: The cipher suites to support.
        cipher_suites_len: The number of `cipher_suites`.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_crypto_provider_builder_set_cipher_suites", rustls_result](
            builder, cipher_suites, cipher_suites_len
        )
    else:
        return rustls()._rustls_crypto_provider_builder_set_cipher_suites(builder, cipher_suites, cipher_suites_len)


def rustls_crypto_provider_builder_build(
    builder: MutPointer[rustls_crypto_provider_builder, _],
    provider_out: MutPointer[Optional[ImmExternalPointer[rustls_crypto_provider]], _],
) -> rustls_result:
    """Builds a `rustls_crypto_provider` from the builder and returns it. Returns an error if the
    builder has already been built.

    The `rustls_crypto_provider_builder` builder is consumed and should not be used
    for further calls, except to `rustls_crypto_provider_builder_free`. The caller must
    still free the builder after a successful build.

    On `RUSTLS_RESULT_OK`, `provider_out` receives a provider owned by the caller, which must
    eventually be freed with `rustls_crypto_provider_free`. On error, `provider_out` is unchanged.

    Args:
        builder: The `rustls_crypto_provider_builder` to use.
        provider_out: OUT: The built crypto provider.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_crypto_provider_builder_build", rustls_result](builder, provider_out)
    else:
        return rustls()._rustls_crypto_provider_builder_build(builder, provider_out)


def rustls_crypto_provider_builder_build_as_default(
    builder: MutPointer[rustls_crypto_provider_builder, _]
) raises FunctionUnavailableError -> rustls_result:
    """Builds a `rustls_crypto_provider` from the builder and sets it as the
    process-wide default crypto provider.

    Afterward, the default provider can be retrieved using `rustls_crypto_provider_default`.

    This can only be done once per process, and will return an error if a
    default provider has already been set, or if the builder has already been built.

    The `rustls_crypto_provider_builder` builder is consumed and should not be used
    for further calls, except to `rustls_crypto_provider_builder_free`. The caller must
    still free the builder after a successful build.

    Deprecated: use `rustls_crypto_provider_builder_build()` and pass the provider explicitly.

    Args:
        builder: The `rustls_crypto_provider_builder` to use.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_crypto_provider_builder_build_as_default`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_crypto_provider_builder_build_as_default", rustls_result](builder)
    else:
        guard case .some(func) = rustls()._rustls_crypto_provider_builder_build_as_default else:
            raise FunctionUnavailableError("rustls_crypto_provider_builder_build_as_default")
        return func(builder)


def rustls_crypto_provider_builder_free(builder: MutPointer[rustls_crypto_provider_builder, _]):
    """Free the `rustls_crypto_provider_builder`.

    Calling with `NULL` is fine.
    Must not be called twice with the same value.

    Args:
        builder: The `rustls_crypto_provider_builder` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_crypto_provider_builder_free", NoneType](builder)
    else:
        rustls()._rustls_crypto_provider_builder_free(builder)


def rustls_ring_crypto_provider() raises FunctionUnavailableError -> (
    Optional[ImmExternalPointer[rustls_crypto_provider]]
):
    """Return the `rustls_crypto_provider` backed by the `*ring*` cryptography library.

    The caller owns the returned `rustls_crypto_provider` and must free it using
    `rustls_crypto_provider_free`.

    Deprecated: no support for post-quantum algorithms.

    Returns:
        A pointer to the `rustls_crypto_provider`, or `None` if there is none.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_ring_crypto_provider`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_ring_crypto_provider", Optional[ImmExternalPointer[rustls_crypto_provider]]]()
    else:
        guard case .some(func) = rustls()._rustls_ring_crypto_provider else:
            raise FunctionUnavailableError("rustls_ring_crypto_provider")
        return func()


def rustls_aws_lc_rs_crypto_provider() raises FunctionUnavailableError -> (
    Optional[ImmExternalPointer[rustls_crypto_provider]]
):
    """Return the `rustls_crypto_provider` backed by the `aws-lc-rs` cryptography library.

    The caller owns the returned `rustls_crypto_provider` and must free it using
    `rustls_crypto_provider_free`.

    Returns:
        A pointer to the `rustls_crypto_provider`, or `None` if there is none.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_aws_lc_rs_crypto_provider`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_aws_lc_rs_crypto_provider", Optional[ImmExternalPointer[rustls_crypto_provider]]]()
    else:
        guard case .some(func) = rustls()._rustls_aws_lc_rs_crypto_provider else:
            raise FunctionUnavailableError("rustls_aws_lc_rs_crypto_provider")
        return func()


def rustls_default_fips_provider() raises FunctionUnavailableError -> (
    Optional[ImmExternalPointer[rustls_crypto_provider]]
):
    """Return a `rustls_crypto_provider` that uses FIPS140-3 approved cryptography.

    Using this function expresses in your code that you require FIPS-approved cryptography,
    and will not compile if you make a mistake with cargo features.

    See the upstream [rustls FIPS documentation][FIPS] for more information.

    The caller owns the returned `rustls_crypto_provider` and must free it using
    `rustls_crypto_provider_free`.

    [FIPS]: https://docs.rs/rustls/latest/rustls/manual/_06_fips/index.html

    Returns:
        A pointer to the `rustls_crypto_provider`, or `None` if there is none.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_default_fips_provider`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_default_fips_provider", Optional[ImmExternalPointer[rustls_crypto_provider]]]()
    else:
        guard case .some(func) = rustls()._rustls_default_fips_provider else:
            raise FunctionUnavailableError("rustls_default_fips_provider")
        return func()


def rustls_crypto_provider_default() raises FunctionUnavailableError -> (
    Optional[ImmExternalPointer[rustls_crypto_provider]]
):
    """Retrieve a pointer to the process default `rustls_crypto_provider`.

    This may return `NULL` if no process default provider has been set using
    `rustls_crypto_provider_builder_build_as_default`.

    The caller owns the returned `rustls_crypto_provider` and must free it with
    `rustls_crypto_provider_free`.

    Deprecated: construct a crypto provider and pass it explicitly.

    Returns:
        A pointer to the `rustls_crypto_provider`, or `None` if there is none.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_crypto_provider_default`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_crypto_provider_default", Optional[ImmExternalPointer[rustls_crypto_provider]]]()
    else:
        guard case .some(func) = rustls()._rustls_crypto_provider_default else:
            raise FunctionUnavailableError("rustls_crypto_provider_default")
        return func()


def rustls_crypto_provider_ciphersuites_len(provider: ImmPointer[rustls_crypto_provider, _]) -> c_size_t:
    """Returns the number of cipher suites the `rustls_crypto_provider` supports.

    Valid indices for `rustls_crypto_provider_ciphersuites_get` range from 0 (inclusive) to the
    returned length (exclusive).

    This function will return 0 if the `provider` is NULL.

    Args:
        provider: The `rustls_crypto_provider` to use.

    Returns:
        The number of cipher suites.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_crypto_provider_ciphersuites_len", c_size_t](provider)
    else:
        return rustls()._rustls_crypto_provider_ciphersuites_len(provider)


def rustls_crypto_provider_ciphersuites_get(
    provider: ImmPointer[rustls_crypto_provider, _], index: c_size_t
) -> Optional[ImmExternalPointer[rustls_supported_ciphersuite]]:
    """Retrieve a pointer to a supported cipher suite of the `rustls_crypto_provider`.

    This function will return NULL if the `provider` is NULL, or if the index is out of bounds
    with respect to `rustls_crypto_provider_ciphersuites_len`.

    The lifetime of the returned `rustls_supported_ciphersuite` is equal to the lifetime of the
    `provider` and should not be used after the `provider` is freed. The returned pointer is
    borrowed and must not be freed.

    Args:
        provider: The `rustls_crypto_provider` to use.
        index: The zero-based index to look up.

    Returns:
        A pointer to the `rustls_supported_ciphersuite`, or `None` if there is none.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_crypto_provider_ciphersuites_get", Optional[ImmExternalPointer[rustls_supported_ciphersuite]]
        ](provider, index)
    else:
        return rustls()._rustls_crypto_provider_ciphersuites_get(provider, index)


def rustls_crypto_provider_load_key(
    provider: ImmPointer[rustls_crypto_provider, _],
    private_key: ImmPointer[UInt8, _],
    private_key_len: c_size_t,
    signing_key_out: MutPointer[Optional[MutExternalPointer[rustls_signing_key]], _],
) -> rustls_result:
    """Load a private key from the provided PEM content using the crypto provider.

    `private_key` must point to a buffer of `private_key_len` bytes, containing
    a PEM-encoded private key. The exact formats supported will differ based on
    the crypto provider in use. The default providers support PKCS#1, PKCS#8 or
    SEC1 formats.

    When this function returns `RUSTLS_RESULT_OK`, a pointer to a `rustls_signing_key`
    is written to `signing_key_out`. The caller owns the returned `rustls_signing_key`
    and must free it with `rustls_signing_key_free`.

    The function copies the private key data and does not retain `private_key`. On error,
    `signing_key_out` is unchanged.

    Args:
        provider: The `rustls_crypto_provider` to use.
        private_key: The PEM-encoded private key.
        private_key_len: The length of `private_key`, in bytes.
        signing_key_out: OUT: The loaded signing key.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_crypto_provider_load_key", rustls_result](
            provider, private_key, private_key_len, signing_key_out
        )
    else:
        return rustls()._rustls_crypto_provider_load_key(provider, private_key, private_key_len, signing_key_out)


def rustls_crypto_provider_random(
    provider: ImmPointer[rustls_crypto_provider, _], buff: MutPointer[UInt8, _], len: c_size_t
) -> rustls_result:
    """Write `len` bytes of cryptographically secure random data to `buff` using the crypto provider.

    `buff` must point to a buffer of at least `len` bytes. The caller maintains ownership
    of the buffer.

    Returns `RUSTLS_RESULT_OK` on success, or `RUSTLS_RESULT_GET_RANDOM_FAILED` on failure.

    Args:
        provider: The `rustls_crypto_provider` to use.
        buff: The buffer to fill.
        len: The size of `buff`, in bytes.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_crypto_provider_random", rustls_result](provider, buff, len)
    else:
        return rustls()._rustls_crypto_provider_random(provider, buff, len)


def rustls_crypto_provider_fips(provider: ImmPointer[rustls_crypto_provider, _]) -> Bool:
    """Returns true if the `rustls_crypto_provider` is operating in FIPS mode.

    This covers only the cryptographic parts of FIPS approval. There are also
    TLS protocol-level recommendations made by NIST. You should prefer to call
    `rustls_client_config_fips` or `rustls_server_config_fips` which take these
    into account.

    Args:
        provider: The `rustls_crypto_provider` to use.

    Returns:
        Whether it is FIPS compatible.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_crypto_provider_fips", Bool](provider)
    else:
        return rustls()._rustls_crypto_provider_fips(provider)


def rustls_crypto_provider_free(provider: ImmPointer[rustls_crypto_provider, _]):
    """Frees the `rustls_crypto_provider`.

    Calling with `NULL` is fine.
    Must not be called twice with the same value.

    Args:
        provider: The `rustls_crypto_provider` to free.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_crypto_provider_free", NoneType](provider)
    else:
        rustls()._rustls_crypto_provider_free(provider)


def rustls_default_crypto_provider_ciphersuites_len() raises FunctionUnavailableError -> c_size_t:
    """Returns the number of cipher suites the default process-wide crypto provider supports.

    Valid indices for `rustls_default_crypto_provider_ciphersuites_get` range from 0 (inclusive)
    to the returned length (exclusive).

    This function will return 0 if no process-wide default `rustls_crypto_provider` is available.

    Deprecated: use `rustls_crypto_provider_ciphersuites_len()`.

    Returns:
        The number of cipher suites.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_default_crypto_provider_ciphersuites_len`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_default_crypto_provider_ciphersuites_len", c_size_t]()
    else:
        guard case .some(func) = rustls()._rustls_default_crypto_provider_ciphersuites_len else:
            raise FunctionUnavailableError("rustls_default_crypto_provider_ciphersuites_len")
        return func()


def rustls_default_crypto_provider_ciphersuites_get(
    index: c_size_t,
) raises FunctionUnavailableError -> Optional[ImmExternalPointer[rustls_supported_ciphersuite]]:
    """Retrieve a pointer to a supported cipher suite of the default process-wide crypto provider.

    This function returns NULL if no process-wide default provider is available or if `index` is
    out of bounds with respect to `rustls_default_crypto_provider_ciphersuites_len`.

    The lifetime of the returned `rustls_supported_ciphersuite` is static, as the process-wide
    default provider lives for as long as the process. The returned pointer is borrowed and must
    not be freed.

    Deprecated: use `rustls_crypto_provider_ciphersuites_get()`.

    Args:
        index: The zero-based index to look up.

    Returns:
        A pointer to the `rustls_supported_ciphersuite`, or `None` if there is none.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_default_crypto_provider_ciphersuites_get`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call[
            "rustls_default_crypto_provider_ciphersuites_get",
            Optional[ImmExternalPointer[rustls_supported_ciphersuite]],
        ](index)
    else:
        guard case .some(func) = rustls()._rustls_default_crypto_provider_ciphersuites_get else:
            raise FunctionUnavailableError("rustls_default_crypto_provider_ciphersuites_get")
        return func(index)


def rustls_default_crypto_provider_random(
    buff: MutPointer[UInt8, _], len: c_size_t
) raises FunctionUnavailableError -> rustls_result:
    """Write `len` bytes of cryptographically secure random data to `buff` using the process-wide
    default crypto provider.

    `buff` must point to a buffer of at least `len` bytes. The caller maintains ownership
    of the buffer.

    Returns `RUSTLS_RESULT_OK` on success, and one of `RUSTLS_RESULT_NO_DEFAULT_CRYPTO_PROVIDER`
    or `RUSTLS_RESULT_GET_RANDOM_FAILED` on failure.

    Deprecated: use `rustls_crypto_provider_random()`.

    Args:
        buff: The buffer to fill.
        len: The size of `buff`, in bytes.

    Returns:
        `RUSTLS_RESULT_OK` on success, or another `RUSTLS_RESULT_*` code on error.

    Raises:
        FunctionUnavailableError: If the loaded librustls does not export `rustls_default_crypto_provider_random`.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_default_crypto_provider_random", rustls_result](buff, len)
    else:
        guard case .some(func) = rustls()._rustls_default_crypto_provider_random else:
            raise FunctionUnavailableError("rustls_default_crypto_provider_random")
        return func(buff, len)


def rustls_supported_hpke() -> Optional[ImmExternalPointer[rustls_hpke]]:
    """Returns a pointer to the supported `rustls_hpke` Hybrid Public Key Encryption (HPKE)
    suites, or `NULL` if HPKE is not supported.

    HPKE is only supported with the `aws-lc-rs` cryptography provider.

    The returned pointer has a static lifetime equal to that of the program and does not
    need to be freed.

    Returns:
        A pointer to the `rustls_hpke`, or `None` if there is none.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_supported_hpke", Optional[ImmExternalPointer[rustls_hpke]]]()
    else:
        return rustls()._rustls_supported_hpke()
