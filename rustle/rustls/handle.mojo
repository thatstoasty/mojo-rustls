"""Function pointers for the `rustls.h` C API, resolved from librustls with `dlopen`."""
from rustle.rustls.acceptor import rustls_acceptor
from rustle.rustls.certificate import rustls_certificate
from rustle.rustls.ciphersuite import rustls_supported_ciphersuite
from rustle.rustls.client import rustls_client_config_builder
from rustle.rustls.connection import rustls_handshake_kind
from rustle.rustls.crypto_provider import rustls_crypto_provider, rustls_crypto_provider_builder, rustls_hpke
from rustle.rustls.io import rustls_io_result
from rustle.rustls.result import rustls_result
from rustle.rustls.root_cert_store import rustls_root_cert_store_builder
from rustle.rustls.server import rustls_server_config_builder
from rustle.rustls.slice import rustls_slice_bytes, rustls_str
from rustle.rustls.types import ImmExternalPointer, MutExternalPointer
from rustle.rustls.verifier import (
    rustls_server_cert_verifier,
    rustls_web_pki_client_cert_verifier_builder,
    rustls_web_pki_server_cert_verifier_builder,
)
from rustle.rustls.version import rustls_tls_version
from std import os
from std.ffi import RTLD, CompilationTarget, OwnedDLHandle, _DLCallable, c_size_t
from std.sys.defines import get_defined_string


def _find_rustls_library() raises -> String:
    """Locate ``librustls`` at runtime.

    Used when the path was not fixed at compile time with ``-D RUSTLS_LIB_PATH=...``.
    Checks, in order:

    1. The ``RUSTLS_LIB_PATH`` environment variable.
    2. ``$CONDA_PREFIX/lib/librustls.{dylib,so}``. ``pixi run`` sets ``CONDA_PREFIX``
       to the project environment (``.pixi/envs/default``), so this finds the
       bundled library when running through pixi.

    Returns:
        Library path string for ``OwnedDLHandle``.

    Raises:
        Error: If neither ``RUSTLS_LIB_PATH`` nor ``CONDA_PREFIX`` is set.
    """
    var path = os.getenv("RUSTLS_LIB_PATH")
    if path != "":
        return path

    var prefix = os.getenv("CONDA_PREFIX", "")
    if prefix != "":
        comptime if CompilationTarget.is_macos():
            return String(t"{prefix}/lib/librustls.dylib")
        else:
            return String(t"{prefix}/lib/librustls.so")
    else:
        raise Error(
            "The path to the rustls-ffi library is not set. Set it at compile time with `-D"
            " RUSTLS_LIB_PATH=/path/to/librustls.dylib` (`.so` on Linux), or at runtime with the `RUSTLS_LIB_PATH`"
            " environment variable. Or run through `pixi run` (or activate a conda environment with rustls-ffi"
            " installed) so that `$CONDA_PREFIX/lib` contains it."
        )


def _resolve[
    T: RegisterPassable
](ref lib: OwnedDLHandle, name: StaticString) raises -> _DLCallable[T, ImmUntrackedOrigin]:
    """Looks up a C function in the rustls-ffi library.

    The returned callable is tied to `lib` by origin. `rustls_handle` stores both the
    handle and every callable in the process-global binding, which is only freed
    at exit, so the callables can never outlive the handle; the origin is
    widened to untracked so they can be stored as fields.

    Parameters:
        T: The function's C return type.

    Args:
        lib: The loaded rustls-ffi library.
        name: The C symbol name.

    Returns:
        A callable for the function.

    Raises:
        Error: If the symbol is not exported by the library.
    """
    return rebind[_DLCallable[T, ImmUntrackedOrigin]](lib.get_function[T](String(name)))


def _try_resolve[
    T: RegisterPassable
](ref lib: OwnedDLHandle, name: StaticString) -> Optional[_DLCallable[T, ImmUntrackedOrigin]]:
    """Looks up an optional C function in the rustls-ffi library.

    Like `_resolve`, but returns `None` instead of raising when the library does not
    export the symbol. The lookup is a single `dlsym` call.

    Parameters:
        T: The function's C return type.

    Args:
        lib: The loaded rustls-ffi library.
        name: The C symbol name.

    Returns:
        A callable for the function, or `None` if the library does not export it.
    """
    try:
        return _resolve[T](lib, name)
    except:
        return None


struct rustls_handle(Movable):
    """The loaded rustls-ffi library and a cached pointer to each of its functions."""

    var lib: OwnedDLHandle
    """Handle to the dynamically loaded rustls-ffi library."""

    # Function pointers, resolved once in `__init__` so that calls do not each pay for a `dlsym`.
    # Optional functions (see `__init__`) are `None` when the loaded library does not export them.
    var _rustls_acceptor_new: _DLCallable[Optional[MutExternalPointer[rustls_acceptor]], ImmUntrackedOrigin]
    """Cached `rustls_acceptor_new`."""
    var _rustls_acceptor_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_acceptor_free`."""
    var _rustls_acceptor_read_tls: _DLCallable[rustls_io_result, ImmUntrackedOrigin]
    """Cached `rustls_acceptor_read_tls`."""
    var _rustls_acceptor_accept: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_acceptor_accept`."""
    var _rustls_accepted_server_name: _DLCallable[rustls_str, ImmUntrackedOrigin]
    """Cached `rustls_accepted_server_name`."""
    var _rustls_accepted_signature_scheme: _DLCallable[UInt16, ImmUntrackedOrigin]
    """Cached `rustls_accepted_signature_scheme`."""
    var _rustls_accepted_cipher_suite: _DLCallable[UInt16, ImmUntrackedOrigin]
    """Cached `rustls_accepted_cipher_suite`."""
    var _rustls_accepted_alpn: _DLCallable[rustls_slice_bytes, ImmUntrackedOrigin]
    """Cached `rustls_accepted_alpn`."""
    var _rustls_accepted_into_connection: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_accepted_into_connection`."""
    var _rustls_accepted_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_accepted_free`."""
    var _rustls_accepted_alert_write_tls: _DLCallable[rustls_io_result, ImmUntrackedOrigin]
    """Cached `rustls_accepted_alert_write_tls`."""
    var _rustls_accepted_alert_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_accepted_alert_free`."""
    var _rustls_certificate_get_der: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_certificate_get_der`."""
    var _rustls_certified_key_build: Optional[_DLCallable[rustls_result, ImmUntrackedOrigin]]
    """Cached `rustls_certified_key_build`."""
    var _rustls_certified_key_build_with_signing_key: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_certified_key_build_with_signing_key`."""
    var _rustls_certified_key_get_certificate: _DLCallable[
        Optional[ImmExternalPointer[rustls_certificate]], ImmUntrackedOrigin
    ]
    """Cached `rustls_certified_key_get_certificate`."""
    var _rustls_certified_key_clone_with_ocsp: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_certified_key_clone_with_ocsp`."""
    var _rustls_certified_key_keys_match: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_certified_key_keys_match`."""
    var _rustls_certified_key_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_certified_key_free`."""
    var _rustls_root_cert_store_builder_new: _DLCallable[
        Optional[MutExternalPointer[rustls_root_cert_store_builder]], ImmUntrackedOrigin
    ]
    """Cached `rustls_root_cert_store_builder_new`."""
    var _rustls_root_cert_store_builder_add_pem: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_root_cert_store_builder_add_pem`."""
    var _rustls_root_cert_store_builder_load_roots_from_file: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_root_cert_store_builder_load_roots_from_file`."""
    var _rustls_root_cert_store_builder_build: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_root_cert_store_builder_build`."""
    var _rustls_root_cert_store_builder_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_root_cert_store_builder_free`."""
    var _rustls_root_cert_store_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_root_cert_store_free`."""
    var _rustls_supported_ciphersuite_get_suite: _DLCallable[UInt16, ImmUntrackedOrigin]
    """Cached `rustls_supported_ciphersuite_get_suite`."""
    var _rustls_supported_ciphersuite_get_name: _DLCallable[rustls_str, ImmUntrackedOrigin]
    """Cached `rustls_supported_ciphersuite_get_name`."""
    var _rustls_supported_ciphersuite_protocol_version: _DLCallable[rustls_tls_version, ImmUntrackedOrigin]
    """Cached `rustls_supported_ciphersuite_protocol_version`."""
    var _rustls_client_config_builder_new: Optional[
        _DLCallable[Optional[MutExternalPointer[rustls_client_config_builder]], ImmUntrackedOrigin]
    ]
    """Cached `rustls_client_config_builder_new`."""
    var _rustls_client_config_builder_new_custom: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_new_custom`."""
    var _rustls_client_config_builder_dangerous_set_certificate_verifier: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_dangerous_set_certificate_verifier`."""
    var _rustls_client_config_builder_set_server_verifier: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_set_server_verifier`."""
    var _rustls_client_config_builder_set_alpn_protocols: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_set_alpn_protocols`."""
    var _rustls_client_config_builder_set_check_selected_alpn: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_set_check_selected_alpn`."""
    var _rustls_client_config_builder_set_send_ticket_request: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_set_send_ticket_request`."""
    var _rustls_client_config_builder_set_enable_sni: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_set_enable_sni`."""
    var _rustls_client_config_builder_set_certified_key: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_set_certified_key`."""
    var _rustls_client_config_builder_set_key_log_file: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_set_key_log_file`."""
    var _rustls_client_config_builder_set_key_log: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_set_key_log`."""
    var _rustls_client_config_builder_enable_ech: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_enable_ech`."""
    var _rustls_client_config_builder_enable_ech_grease: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_enable_ech_grease`."""
    var _rustls_client_config_builder_build: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_build`."""
    var _rustls_client_config_builder_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_client_config_builder_free`."""
    var _rustls_client_config_fips: _DLCallable[Bool, ImmUntrackedOrigin]
    """Cached `rustls_client_config_fips`."""
    var _rustls_client_config_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_client_config_free`."""
    var _rustls_client_connection_new: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_connection_new`."""
    var _rustls_client_connection_new_alpn: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_connection_new_alpn`."""
    var _rustls_connection_set_userdata: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_connection_set_userdata`."""
    var _rustls_connection_set_log_callback: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_connection_set_log_callback`."""
    var _rustls_connection_read_tls: _DLCallable[rustls_io_result, ImmUntrackedOrigin]
    """Cached `rustls_connection_read_tls`."""
    var _rustls_connection_write_tls: _DLCallable[rustls_io_result, ImmUntrackedOrigin]
    """Cached `rustls_connection_write_tls`."""
    var _rustls_connection_write_tls_vectored: _DLCallable[rustls_io_result, ImmUntrackedOrigin]
    """Cached `rustls_connection_write_tls_vectored`."""
    var _rustls_connection_process_new_packets: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_connection_process_new_packets`."""
    var _rustls_connection_wants_read: _DLCallable[Bool, ImmUntrackedOrigin]
    """Cached `rustls_connection_wants_read`."""
    var _rustls_connection_wants_write: _DLCallable[Bool, ImmUntrackedOrigin]
    """Cached `rustls_connection_wants_write`."""
    var _rustls_connection_is_handshaking: _DLCallable[Bool, ImmUntrackedOrigin]
    """Cached `rustls_connection_is_handshaking`."""
    var _rustls_connection_handshake_kind: _DLCallable[rustls_handshake_kind, ImmUntrackedOrigin]
    """Cached `rustls_connection_handshake_kind`."""
    var _rustls_connection_set_buffer_limit: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_connection_set_buffer_limit`."""
    var _rustls_connection_send_close_notify: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_connection_send_close_notify`."""
    var _rustls_connection_refresh_traffic_keys: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_connection_refresh_traffic_keys`."""
    var _rustls_connection_get_peer_certificate: _DLCallable[
        Optional[ImmExternalPointer[rustls_certificate]], ImmUntrackedOrigin
    ]
    """Cached `rustls_connection_get_peer_certificate`."""
    var _rustls_connection_get_alpn_protocol: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_connection_get_alpn_protocol`."""
    var _rustls_connection_get_protocol_version: _DLCallable[UInt16, ImmUntrackedOrigin]
    """Cached `rustls_connection_get_protocol_version`."""
    var _rustls_connection_get_negotiated_ciphersuite: _DLCallable[UInt16, ImmUntrackedOrigin]
    """Cached `rustls_connection_get_negotiated_ciphersuite`."""
    var _rustls_connection_get_negotiated_ciphersuite_name: _DLCallable[rustls_str, ImmUntrackedOrigin]
    """Cached `rustls_connection_get_negotiated_ciphersuite_name`."""
    var _rustls_connection_get_negotiated_key_exchange_group: _DLCallable[UInt16, ImmUntrackedOrigin]
    """Cached `rustls_connection_get_negotiated_key_exchange_group`."""
    var _rustls_connection_get_negotiated_key_exchange_group_name: _DLCallable[rustls_str, ImmUntrackedOrigin]
    """Cached `rustls_connection_get_negotiated_key_exchange_group_name`."""
    var _rustls_connection_get_tls13_tickets_received: _DLCallable[UInt32, ImmUntrackedOrigin]
    """Cached `rustls_connection_get_tls13_tickets_received`."""
    var _rustls_connection_write: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_connection_write`."""
    var _rustls_connection_read: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_connection_read`."""
    var _rustls_connection_read_2: Optional[_DLCallable[rustls_result, ImmUntrackedOrigin]]
    """Cached `rustls_connection_read_2`."""
    var _rustls_connection_fips: _DLCallable[Bool, ImmUntrackedOrigin]
    """Cached `rustls_connection_fips`."""
    var _rustls_connection_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_connection_free`."""
    var _rustls_crypto_provider_builder_new_from_default: Optional[_DLCallable[rustls_result, ImmUntrackedOrigin]]
    """Cached `rustls_crypto_provider_builder_new_from_default`."""
    var _rustls_crypto_provider_builder_new_with_base: _DLCallable[
        Optional[MutExternalPointer[rustls_crypto_provider_builder]], ImmUntrackedOrigin
    ]
    """Cached `rustls_crypto_provider_builder_new_with_base`."""
    var _rustls_crypto_provider_builder_set_cipher_suites: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_crypto_provider_builder_set_cipher_suites`."""
    var _rustls_crypto_provider_builder_build: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_crypto_provider_builder_build`."""
    var _rustls_crypto_provider_builder_build_as_default: Optional[_DLCallable[rustls_result, ImmUntrackedOrigin]]
    """Cached `rustls_crypto_provider_builder_build_as_default`."""
    var _rustls_crypto_provider_builder_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_crypto_provider_builder_free`."""
    var _rustls_ring_crypto_provider: Optional[
        _DLCallable[Optional[ImmExternalPointer[rustls_crypto_provider]], ImmUntrackedOrigin]
    ]
    """Cached `rustls_ring_crypto_provider`."""
    var _rustls_aws_lc_rs_crypto_provider: Optional[
        _DLCallable[Optional[ImmExternalPointer[rustls_crypto_provider]], ImmUntrackedOrigin]
    ]
    """Cached `rustls_aws_lc_rs_crypto_provider`."""
    var _rustls_default_fips_provider: Optional[
        _DLCallable[Optional[ImmExternalPointer[rustls_crypto_provider]], ImmUntrackedOrigin]
    ]
    """Cached `rustls_default_fips_provider`."""
    var _rustls_crypto_provider_default: Optional[
        _DLCallable[Optional[ImmExternalPointer[rustls_crypto_provider]], ImmUntrackedOrigin]
    ]
    """Cached `rustls_crypto_provider_default`."""
    var _rustls_crypto_provider_ciphersuites_len: _DLCallable[c_size_t, ImmUntrackedOrigin]
    """Cached `rustls_crypto_provider_ciphersuites_len`."""
    var _rustls_crypto_provider_ciphersuites_get: _DLCallable[
        Optional[ImmExternalPointer[rustls_supported_ciphersuite]], ImmUntrackedOrigin
    ]
    """Cached `rustls_crypto_provider_ciphersuites_get`."""
    var _rustls_crypto_provider_load_key: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_crypto_provider_load_key`."""
    var _rustls_crypto_provider_random: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_crypto_provider_random`."""
    var _rustls_crypto_provider_fips: _DLCallable[Bool, ImmUntrackedOrigin]
    """Cached `rustls_crypto_provider_fips`."""
    var _rustls_crypto_provider_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_crypto_provider_free`."""
    var _rustls_default_crypto_provider_ciphersuites_len: Optional[_DLCallable[c_size_t, ImmUntrackedOrigin]]
    """Cached `rustls_default_crypto_provider_ciphersuites_len`."""
    var _rustls_default_crypto_provider_ciphersuites_get: Optional[
        _DLCallable[Optional[ImmExternalPointer[rustls_supported_ciphersuite]], ImmUntrackedOrigin]
    ]
    """Cached `rustls_default_crypto_provider_ciphersuites_get`."""
    var _rustls_default_crypto_provider_random: Optional[_DLCallable[rustls_result, ImmUntrackedOrigin]]
    """Cached `rustls_default_crypto_provider_random`."""
    var _rustls_signing_key_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_signing_key_free`."""
    var _rustls_supported_hpke: _DLCallable[Optional[ImmExternalPointer[rustls_hpke]], ImmUntrackedOrigin]
    """Cached `rustls_supported_hpke`."""
    var _rustls_handshake_kind_str: _DLCallable[rustls_str, ImmUntrackedOrigin]
    """Cached `rustls_handshake_kind_str`."""
    var _rustls_error: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_error`."""
    var _rustls_result_is_cert_error: _DLCallable[Bool, ImmUntrackedOrigin]
    """Cached `rustls_result_is_cert_error`."""
    var _rustls_log_level_str: _DLCallable[rustls_str, ImmUntrackedOrigin]
    """Cached `rustls_log_level_str`."""
    var _rustls_slice_slice_bytes_len: _DLCallable[c_size_t, ImmUntrackedOrigin]
    """Cached `rustls_slice_slice_bytes_len`."""
    var _rustls_slice_slice_bytes_get: _DLCallable[rustls_slice_bytes, ImmUntrackedOrigin]
    """Cached `rustls_slice_slice_bytes_get`."""
    var _rustls_slice_str_len: _DLCallable[c_size_t, ImmUntrackedOrigin]
    """Cached `rustls_slice_str_len`."""
    var _rustls_slice_str_get: _DLCallable[rustls_str, ImmUntrackedOrigin]
    """Cached `rustls_slice_str_get`."""
    var _rustls_server_config_builder_new: Optional[
        _DLCallable[Optional[MutExternalPointer[rustls_server_config_builder]], ImmUntrackedOrigin]
    ]
    """Cached `rustls_server_config_builder_new`."""
    var _rustls_server_config_builder_new_custom: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_new_custom`."""
    var _rustls_server_config_builder_set_client_verifier: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_set_client_verifier`."""
    var _rustls_server_config_builder_set_key_log_file: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_set_key_log_file`."""
    var _rustls_server_config_builder_set_key_log: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_set_key_log`."""
    var _rustls_server_config_builder_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_free`."""
    var _rustls_server_config_builder_set_ignore_client_order: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_set_ignore_client_order`."""
    var _rustls_server_config_builder_set_send_tls13_tickets: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_set_send_tls13_tickets`."""
    var _rustls_server_config_builder_set_max_tls13_tickets: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_set_max_tls13_tickets`."""
    var _rustls_server_config_builder_set_alpn_protocols: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_set_alpn_protocols`."""
    var _rustls_server_config_builder_set_certified_keys: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_set_certified_keys`."""
    var _rustls_server_config_builder_build: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_build`."""
    var _rustls_server_config_fips: _DLCallable[Bool, ImmUntrackedOrigin]
    """Cached `rustls_server_config_fips`."""
    var _rustls_server_config_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_server_config_free`."""
    var _rustls_server_connection_new: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_server_connection_new`."""
    var _rustls_server_connection_get_server_name: _DLCallable[rustls_str, ImmUntrackedOrigin]
    """Cached `rustls_server_connection_get_server_name`."""
    var _rustls_server_config_builder_set_hello_callback: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_set_hello_callback`."""
    var _rustls_client_hello_select_certified_key: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_client_hello_select_certified_key`."""
    var _rustls_server_config_builder_set_persistence: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_server_config_builder_set_persistence`."""
    var _rustls_client_cert_verifier_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_client_cert_verifier_free`."""
    var _rustls_web_pki_client_cert_verifier_builder_new: Optional[
        _DLCallable[Optional[MutExternalPointer[rustls_web_pki_client_cert_verifier_builder]], ImmUntrackedOrigin]
    ]
    """Cached `rustls_web_pki_client_cert_verifier_builder_new`."""
    var _rustls_web_pki_client_cert_verifier_builder_new_with_provider: _DLCallable[
        Optional[MutExternalPointer[rustls_web_pki_client_cert_verifier_builder]], ImmUntrackedOrigin
    ]
    """Cached `rustls_web_pki_client_cert_verifier_builder_new_with_provider`."""
    var _rustls_web_pki_client_cert_verifier_builder_add_crl: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_web_pki_client_cert_verifier_builder_add_crl`."""
    var _rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation: _DLCallable[
        rustls_result, ImmUntrackedOrigin
    ]
    """Cached `rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation`."""
    var _rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status: _DLCallable[
        rustls_result, ImmUntrackedOrigin
    ]
    """Cached `rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status`."""
    var _rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated: _DLCallable[
        rustls_result, ImmUntrackedOrigin
    ]
    """Cached `rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated`."""
    var _rustls_web_pki_client_cert_verifier_clear_root_hint_subjects: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_web_pki_client_cert_verifier_clear_root_hint_subjects`."""
    var _rustls_web_pki_client_cert_verifier_add_root_hint_subjects: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_web_pki_client_cert_verifier_add_root_hint_subjects`."""
    var _rustls_web_pki_client_cert_verifier_builder_build: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_web_pki_client_cert_verifier_builder_build`."""
    var _rustls_web_pki_client_cert_verifier_builder_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_web_pki_client_cert_verifier_builder_free`."""
    var _rustls_web_pki_server_cert_verifier_builder_new: Optional[
        _DLCallable[Optional[MutExternalPointer[rustls_web_pki_server_cert_verifier_builder]], ImmUntrackedOrigin]
    ]
    """Cached `rustls_web_pki_server_cert_verifier_builder_new`."""
    var _rustls_web_pki_server_cert_verifier_builder_new_with_provider: _DLCallable[
        Optional[MutExternalPointer[rustls_web_pki_server_cert_verifier_builder]], ImmUntrackedOrigin
    ]
    """Cached `rustls_web_pki_server_cert_verifier_builder_new_with_provider`."""
    var _rustls_web_pki_server_cert_verifier_builder_add_crl: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_web_pki_server_cert_verifier_builder_add_crl`."""
    var _rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation: _DLCallable[
        rustls_result, ImmUntrackedOrigin
    ]
    """Cached `rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation`."""
    var _rustls_web_pki_server_cert_verifier_allow_unknown_revocation_status: _DLCallable[
        rustls_result, ImmUntrackedOrigin
    ]
    """Cached `rustls_web_pki_server_cert_verifier_allow_unknown_revocation_status`."""
    var _rustls_web_pki_server_cert_verifier_enforce_revocation_expiry: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_web_pki_server_cert_verifier_enforce_revocation_expiry`."""
    var _rustls_web_pki_server_cert_verifier_builder_build: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_web_pki_server_cert_verifier_builder_build`."""
    var _rustls_web_pki_server_cert_verifier_builder_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_web_pki_server_cert_verifier_builder_free`."""
    var _rustls_platform_server_cert_verifier: Optional[_DLCallable[rustls_result, ImmUntrackedOrigin]]
    """Cached `rustls_platform_server_cert_verifier`."""
    var _rustls_platform_server_cert_verifier_with_provider: Optional[
        _DLCallable[Optional[MutExternalPointer[rustls_server_cert_verifier]], ImmUntrackedOrigin]
    ]
    """Cached `rustls_platform_server_cert_verifier_with_provider`."""
    var _rustls_platform_server_cert_verifier_try_with_provider: _DLCallable[rustls_result, ImmUntrackedOrigin]
    """Cached `rustls_platform_server_cert_verifier_try_with_provider`."""
    var _rustls_server_cert_verifier_free: _DLCallable[NoneType, ImmUntrackedOrigin]
    """Cached `rustls_server_cert_verifier_free`."""
    var _rustls_version: _DLCallable[rustls_str, ImmUntrackedOrigin]
    """Cached `rustls_version`."""

    def __init__(out self):
        """Loads the rustls-ffi library and resolves its functions.

        Aborts if the library cannot be loaded or lacks a required function.
        """
        try:
            var defined_path = get_defined_string["RUSTLS_LIB_PATH", ""]()
            if defined_path != "":
                self.lib = OwnedDLHandle(defined_path, RTLD.LAZY)
            else:
                self.lib = OwnedDLHandle(_find_rustls_library(), RTLD.LAZY)

            # `_resolve` raises if the library does not export the symbol, so a library missing one
            # of these fails to load here.
            self._rustls_acceptor_new = _resolve[Optional[MutExternalPointer[rustls_acceptor]]](
                self.lib, "rustls_acceptor_new"
            )
            self._rustls_acceptor_free = _resolve[NoneType](self.lib, "rustls_acceptor_free")
            self._rustls_acceptor_read_tls = _resolve[rustls_io_result](self.lib, "rustls_acceptor_read_tls")
            self._rustls_acceptor_accept = _resolve[rustls_result](self.lib, "rustls_acceptor_accept")
            self._rustls_accepted_server_name = _resolve[rustls_str](self.lib, "rustls_accepted_server_name")
            self._rustls_accepted_signature_scheme = _resolve[UInt16](self.lib, "rustls_accepted_signature_scheme")
            self._rustls_accepted_cipher_suite = _resolve[UInt16](self.lib, "rustls_accepted_cipher_suite")
            self._rustls_accepted_alpn = _resolve[rustls_slice_bytes](self.lib, "rustls_accepted_alpn")
            self._rustls_accepted_into_connection = _resolve[rustls_result](self.lib, "rustls_accepted_into_connection")
            self._rustls_accepted_free = _resolve[NoneType](self.lib, "rustls_accepted_free")
            self._rustls_accepted_alert_write_tls = _resolve[rustls_io_result](
                self.lib, "rustls_accepted_alert_write_tls"
            )
            self._rustls_accepted_alert_free = _resolve[NoneType](self.lib, "rustls_accepted_alert_free")
            self._rustls_certificate_get_der = _resolve[rustls_result](self.lib, "rustls_certificate_get_der")
            self._rustls_certified_key_build_with_signing_key = _resolve[rustls_result](
                self.lib, "rustls_certified_key_build_with_signing_key"
            )
            self._rustls_certified_key_get_certificate = _resolve[Optional[ImmExternalPointer[rustls_certificate]]](
                self.lib, "rustls_certified_key_get_certificate"
            )
            self._rustls_certified_key_clone_with_ocsp = _resolve[rustls_result](
                self.lib, "rustls_certified_key_clone_with_ocsp"
            )
            self._rustls_certified_key_keys_match = _resolve[rustls_result](self.lib, "rustls_certified_key_keys_match")
            self._rustls_certified_key_free = _resolve[NoneType](self.lib, "rustls_certified_key_free")
            self._rustls_root_cert_store_builder_new = _resolve[
                Optional[MutExternalPointer[rustls_root_cert_store_builder]]
            ](self.lib, "rustls_root_cert_store_builder_new")
            self._rustls_root_cert_store_builder_add_pem = _resolve[rustls_result](
                self.lib, "rustls_root_cert_store_builder_add_pem"
            )
            self._rustls_root_cert_store_builder_load_roots_from_file = _resolve[rustls_result](
                self.lib, "rustls_root_cert_store_builder_load_roots_from_file"
            )
            self._rustls_root_cert_store_builder_build = _resolve[rustls_result](
                self.lib, "rustls_root_cert_store_builder_build"
            )
            self._rustls_root_cert_store_builder_free = _resolve[NoneType](
                self.lib, "rustls_root_cert_store_builder_free"
            )
            self._rustls_root_cert_store_free = _resolve[NoneType](self.lib, "rustls_root_cert_store_free")
            self._rustls_supported_ciphersuite_get_suite = _resolve[UInt16](
                self.lib, "rustls_supported_ciphersuite_get_suite"
            )
            self._rustls_supported_ciphersuite_get_name = _resolve[rustls_str](
                self.lib, "rustls_supported_ciphersuite_get_name"
            )
            self._rustls_supported_ciphersuite_protocol_version = _resolve[rustls_tls_version](
                self.lib, "rustls_supported_ciphersuite_protocol_version"
            )
            self._rustls_client_config_builder_new_custom = _resolve[rustls_result](
                self.lib, "rustls_client_config_builder_new_custom"
            )
            self._rustls_client_config_builder_dangerous_set_certificate_verifier = _resolve[rustls_result](
                self.lib, "rustls_client_config_builder_dangerous_set_certificate_verifier"
            )
            self._rustls_client_config_builder_set_server_verifier = _resolve[NoneType](
                self.lib, "rustls_client_config_builder_set_server_verifier"
            )
            self._rustls_client_config_builder_set_alpn_protocols = _resolve[rustls_result](
                self.lib, "rustls_client_config_builder_set_alpn_protocols"
            )
            self._rustls_client_config_builder_set_check_selected_alpn = _resolve[NoneType](
                self.lib, "rustls_client_config_builder_set_check_selected_alpn"
            )
            self._rustls_client_config_builder_set_send_ticket_request = _resolve[rustls_result](
                self.lib, "rustls_client_config_builder_set_send_ticket_request"
            )
            self._rustls_client_config_builder_set_enable_sni = _resolve[NoneType](
                self.lib, "rustls_client_config_builder_set_enable_sni"
            )
            self._rustls_client_config_builder_set_certified_key = _resolve[rustls_result](
                self.lib, "rustls_client_config_builder_set_certified_key"
            )
            self._rustls_client_config_builder_set_key_log_file = _resolve[rustls_result](
                self.lib, "rustls_client_config_builder_set_key_log_file"
            )
            self._rustls_client_config_builder_set_key_log = _resolve[rustls_result](
                self.lib, "rustls_client_config_builder_set_key_log"
            )
            self._rustls_client_config_builder_enable_ech = _resolve[rustls_result](
                self.lib, "rustls_client_config_builder_enable_ech"
            )
            self._rustls_client_config_builder_enable_ech_grease = _resolve[rustls_result](
                self.lib, "rustls_client_config_builder_enable_ech_grease"
            )
            self._rustls_client_config_builder_build = _resolve[rustls_result](
                self.lib, "rustls_client_config_builder_build"
            )
            self._rustls_client_config_builder_free = _resolve[NoneType](self.lib, "rustls_client_config_builder_free")
            self._rustls_client_config_fips = _resolve[Bool](self.lib, "rustls_client_config_fips")
            self._rustls_client_config_free = _resolve[NoneType](self.lib, "rustls_client_config_free")
            self._rustls_client_connection_new = _resolve[rustls_result](self.lib, "rustls_client_connection_new")
            self._rustls_client_connection_new_alpn = _resolve[rustls_result](
                self.lib, "rustls_client_connection_new_alpn"
            )
            self._rustls_connection_set_userdata = _resolve[NoneType](self.lib, "rustls_connection_set_userdata")
            self._rustls_connection_set_log_callback = _resolve[NoneType](
                self.lib, "rustls_connection_set_log_callback"
            )
            self._rustls_connection_read_tls = _resolve[rustls_io_result](self.lib, "rustls_connection_read_tls")
            self._rustls_connection_write_tls = _resolve[rustls_io_result](self.lib, "rustls_connection_write_tls")
            self._rustls_connection_write_tls_vectored = _resolve[rustls_io_result](
                self.lib, "rustls_connection_write_tls_vectored"
            )
            self._rustls_connection_process_new_packets = _resolve[rustls_result](
                self.lib, "rustls_connection_process_new_packets"
            )
            self._rustls_connection_wants_read = _resolve[Bool](self.lib, "rustls_connection_wants_read")
            self._rustls_connection_wants_write = _resolve[Bool](self.lib, "rustls_connection_wants_write")
            self._rustls_connection_is_handshaking = _resolve[Bool](self.lib, "rustls_connection_is_handshaking")
            self._rustls_connection_handshake_kind = _resolve[rustls_handshake_kind](
                self.lib, "rustls_connection_handshake_kind"
            )
            self._rustls_connection_set_buffer_limit = _resolve[NoneType](
                self.lib, "rustls_connection_set_buffer_limit"
            )
            self._rustls_connection_send_close_notify = _resolve[NoneType](
                self.lib, "rustls_connection_send_close_notify"
            )
            self._rustls_connection_refresh_traffic_keys = _resolve[rustls_result](
                self.lib, "rustls_connection_refresh_traffic_keys"
            )
            self._rustls_connection_get_peer_certificate = _resolve[Optional[ImmExternalPointer[rustls_certificate]]](
                self.lib, "rustls_connection_get_peer_certificate"
            )
            self._rustls_connection_get_alpn_protocol = _resolve[NoneType](
                self.lib, "rustls_connection_get_alpn_protocol"
            )
            self._rustls_connection_get_protocol_version = _resolve[UInt16](
                self.lib, "rustls_connection_get_protocol_version"
            )
            self._rustls_connection_get_negotiated_ciphersuite = _resolve[UInt16](
                self.lib, "rustls_connection_get_negotiated_ciphersuite"
            )
            self._rustls_connection_get_negotiated_ciphersuite_name = _resolve[rustls_str](
                self.lib, "rustls_connection_get_negotiated_ciphersuite_name"
            )
            self._rustls_connection_get_negotiated_key_exchange_group = _resolve[UInt16](
                self.lib, "rustls_connection_get_negotiated_key_exchange_group"
            )
            self._rustls_connection_get_negotiated_key_exchange_group_name = _resolve[rustls_str](
                self.lib, "rustls_connection_get_negotiated_key_exchange_group_name"
            )
            self._rustls_connection_get_tls13_tickets_received = _resolve[UInt32](
                self.lib, "rustls_connection_get_tls13_tickets_received"
            )
            self._rustls_connection_write = _resolve[rustls_result](self.lib, "rustls_connection_write")
            self._rustls_connection_read = _resolve[rustls_result](self.lib, "rustls_connection_read")
            self._rustls_connection_fips = _resolve[Bool](self.lib, "rustls_connection_fips")
            self._rustls_connection_free = _resolve[NoneType](self.lib, "rustls_connection_free")
            self._rustls_crypto_provider_builder_new_with_base = _resolve[
                Optional[MutExternalPointer[rustls_crypto_provider_builder]]
            ](self.lib, "rustls_crypto_provider_builder_new_with_base")
            self._rustls_crypto_provider_builder_set_cipher_suites = _resolve[rustls_result](
                self.lib, "rustls_crypto_provider_builder_set_cipher_suites"
            )
            self._rustls_crypto_provider_builder_build = _resolve[rustls_result](
                self.lib, "rustls_crypto_provider_builder_build"
            )
            self._rustls_crypto_provider_builder_free = _resolve[NoneType](
                self.lib, "rustls_crypto_provider_builder_free"
            )
            self._rustls_crypto_provider_ciphersuites_len = _resolve[c_size_t](
                self.lib, "rustls_crypto_provider_ciphersuites_len"
            )
            self._rustls_crypto_provider_ciphersuites_get = _resolve[
                Optional[ImmExternalPointer[rustls_supported_ciphersuite]]
            ](self.lib, "rustls_crypto_provider_ciphersuites_get")
            self._rustls_crypto_provider_load_key = _resolve[rustls_result](self.lib, "rustls_crypto_provider_load_key")
            self._rustls_crypto_provider_random = _resolve[rustls_result](self.lib, "rustls_crypto_provider_random")
            self._rustls_crypto_provider_fips = _resolve[Bool](self.lib, "rustls_crypto_provider_fips")
            self._rustls_crypto_provider_free = _resolve[NoneType](self.lib, "rustls_crypto_provider_free")
            self._rustls_signing_key_free = _resolve[NoneType](self.lib, "rustls_signing_key_free")
            self._rustls_supported_hpke = _resolve[Optional[ImmExternalPointer[rustls_hpke]]](
                self.lib, "rustls_supported_hpke"
            )
            self._rustls_handshake_kind_str = _resolve[rustls_str](self.lib, "rustls_handshake_kind_str")
            self._rustls_error = _resolve[NoneType](self.lib, "rustls_error")
            self._rustls_result_is_cert_error = _resolve[Bool](self.lib, "rustls_result_is_cert_error")
            self._rustls_log_level_str = _resolve[rustls_str](self.lib, "rustls_log_level_str")
            self._rustls_slice_slice_bytes_len = _resolve[c_size_t](self.lib, "rustls_slice_slice_bytes_len")
            self._rustls_slice_slice_bytes_get = _resolve[rustls_slice_bytes](self.lib, "rustls_slice_slice_bytes_get")
            self._rustls_slice_str_len = _resolve[c_size_t](self.lib, "rustls_slice_str_len")
            self._rustls_slice_str_get = _resolve[rustls_str](self.lib, "rustls_slice_str_get")
            self._rustls_server_config_builder_new_custom = _resolve[rustls_result](
                self.lib, "rustls_server_config_builder_new_custom"
            )
            self._rustls_server_config_builder_set_client_verifier = _resolve[NoneType](
                self.lib, "rustls_server_config_builder_set_client_verifier"
            )
            self._rustls_server_config_builder_set_key_log_file = _resolve[rustls_result](
                self.lib, "rustls_server_config_builder_set_key_log_file"
            )
            self._rustls_server_config_builder_set_key_log = _resolve[rustls_result](
                self.lib, "rustls_server_config_builder_set_key_log"
            )
            self._rustls_server_config_builder_free = _resolve[NoneType](self.lib, "rustls_server_config_builder_free")
            self._rustls_server_config_builder_set_ignore_client_order = _resolve[rustls_result](
                self.lib, "rustls_server_config_builder_set_ignore_client_order"
            )
            self._rustls_server_config_builder_set_send_tls13_tickets = _resolve[rustls_result](
                self.lib, "rustls_server_config_builder_set_send_tls13_tickets"
            )
            self._rustls_server_config_builder_set_max_tls13_tickets = _resolve[rustls_result](
                self.lib, "rustls_server_config_builder_set_max_tls13_tickets"
            )
            self._rustls_server_config_builder_set_alpn_protocols = _resolve[rustls_result](
                self.lib, "rustls_server_config_builder_set_alpn_protocols"
            )
            self._rustls_server_config_builder_set_certified_keys = _resolve[rustls_result](
                self.lib, "rustls_server_config_builder_set_certified_keys"
            )
            self._rustls_server_config_builder_build = _resolve[rustls_result](
                self.lib, "rustls_server_config_builder_build"
            )
            self._rustls_server_config_fips = _resolve[Bool](self.lib, "rustls_server_config_fips")
            self._rustls_server_config_free = _resolve[NoneType](self.lib, "rustls_server_config_free")
            self._rustls_server_connection_new = _resolve[rustls_result](self.lib, "rustls_server_connection_new")
            self._rustls_server_connection_get_server_name = _resolve[rustls_str](
                self.lib, "rustls_server_connection_get_server_name"
            )
            self._rustls_server_config_builder_set_hello_callback = _resolve[rustls_result](
                self.lib, "rustls_server_config_builder_set_hello_callback"
            )
            self._rustls_client_hello_select_certified_key = _resolve[rustls_result](
                self.lib, "rustls_client_hello_select_certified_key"
            )
            self._rustls_server_config_builder_set_persistence = _resolve[NoneType](
                self.lib, "rustls_server_config_builder_set_persistence"
            )
            self._rustls_client_cert_verifier_free = _resolve[NoneType](self.lib, "rustls_client_cert_verifier_free")
            self._rustls_web_pki_client_cert_verifier_builder_new_with_provider = _resolve[
                Optional[MutExternalPointer[rustls_web_pki_client_cert_verifier_builder]]
            ](self.lib, "rustls_web_pki_client_cert_verifier_builder_new_with_provider")
            self._rustls_web_pki_client_cert_verifier_builder_add_crl = _resolve[rustls_result](
                self.lib, "rustls_web_pki_client_cert_verifier_builder_add_crl"
            )
            self._rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation = _resolve[rustls_result](
                self.lib, "rustls_web_pki_client_cert_verifier_only_check_end_entity_revocation"
            )
            self._rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status = _resolve[rustls_result](
                self.lib, "rustls_web_pki_client_cert_verifier_allow_unknown_revocation_status"
            )
            self._rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated = _resolve[rustls_result](
                self.lib, "rustls_web_pki_client_cert_verifier_builder_allow_unauthenticated"
            )
            self._rustls_web_pki_client_cert_verifier_clear_root_hint_subjects = _resolve[rustls_result](
                self.lib, "rustls_web_pki_client_cert_verifier_clear_root_hint_subjects"
            )
            self._rustls_web_pki_client_cert_verifier_add_root_hint_subjects = _resolve[rustls_result](
                self.lib, "rustls_web_pki_client_cert_verifier_add_root_hint_subjects"
            )
            self._rustls_web_pki_client_cert_verifier_builder_build = _resolve[rustls_result](
                self.lib, "rustls_web_pki_client_cert_verifier_builder_build"
            )
            self._rustls_web_pki_client_cert_verifier_builder_free = _resolve[NoneType](
                self.lib, "rustls_web_pki_client_cert_verifier_builder_free"
            )
            self._rustls_web_pki_server_cert_verifier_builder_new_with_provider = _resolve[
                Optional[MutExternalPointer[rustls_web_pki_server_cert_verifier_builder]]
            ](self.lib, "rustls_web_pki_server_cert_verifier_builder_new_with_provider")
            self._rustls_web_pki_server_cert_verifier_builder_add_crl = _resolve[rustls_result](
                self.lib, "rustls_web_pki_server_cert_verifier_builder_add_crl"
            )
            self._rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation = _resolve[rustls_result](
                self.lib, "rustls_web_pki_server_cert_verifier_only_check_end_entity_revocation"
            )
            self._rustls_web_pki_server_cert_verifier_allow_unknown_revocation_status = _resolve[rustls_result](
                self.lib, "rustls_web_pki_server_cert_verifier_allow_unknown_revocation_status"
            )
            self._rustls_web_pki_server_cert_verifier_enforce_revocation_expiry = _resolve[rustls_result](
                self.lib, "rustls_web_pki_server_cert_verifier_enforce_revocation_expiry"
            )
            self._rustls_web_pki_server_cert_verifier_builder_build = _resolve[rustls_result](
                self.lib, "rustls_web_pki_server_cert_verifier_builder_build"
            )
            self._rustls_web_pki_server_cert_verifier_builder_free = _resolve[NoneType](
                self.lib, "rustls_web_pki_server_cert_verifier_builder_free"
            )
            self._rustls_platform_server_cert_verifier_try_with_provider = _resolve[rustls_result](
                self.lib, "rustls_platform_server_cert_verifier_try_with_provider"
            )
            self._rustls_server_cert_verifier_free = _resolve[NoneType](self.lib, "rustls_server_cert_verifier_free")
            self._rustls_version = _resolve[rustls_str](self.lib, "rustls_version")

            # Functions that are deprecated or depend on the Cargo features rustls-ffi was built with.
            # Their wrappers raise `FunctionUnavailableError` if they are missing.
            self._rustls_certified_key_build = _try_resolve[rustls_result](self.lib, "rustls_certified_key_build")
            self._rustls_client_config_builder_new = _try_resolve[
                Optional[MutExternalPointer[rustls_client_config_builder]]
            ](self.lib, "rustls_client_config_builder_new")
            self._rustls_connection_read_2 = _try_resolve[rustls_result](self.lib, "rustls_connection_read_2")
            self._rustls_crypto_provider_builder_new_from_default = _try_resolve[rustls_result](
                self.lib, "rustls_crypto_provider_builder_new_from_default"
            )
            self._rustls_crypto_provider_builder_build_as_default = _try_resolve[rustls_result](
                self.lib, "rustls_crypto_provider_builder_build_as_default"
            )
            self._rustls_ring_crypto_provider = _try_resolve[Optional[ImmExternalPointer[rustls_crypto_provider]]](
                self.lib, "rustls_ring_crypto_provider"
            )
            self._rustls_aws_lc_rs_crypto_provider = _try_resolve[Optional[ImmExternalPointer[rustls_crypto_provider]]](
                self.lib, "rustls_aws_lc_rs_crypto_provider"
            )
            self._rustls_default_fips_provider = _try_resolve[Optional[ImmExternalPointer[rustls_crypto_provider]]](
                self.lib, "rustls_default_fips_provider"
            )
            self._rustls_crypto_provider_default = _try_resolve[Optional[ImmExternalPointer[rustls_crypto_provider]]](
                self.lib, "rustls_crypto_provider_default"
            )
            self._rustls_default_crypto_provider_ciphersuites_len = _try_resolve[c_size_t](
                self.lib, "rustls_default_crypto_provider_ciphersuites_len"
            )
            self._rustls_default_crypto_provider_ciphersuites_get = _try_resolve[
                Optional[ImmExternalPointer[rustls_supported_ciphersuite]]
            ](self.lib, "rustls_default_crypto_provider_ciphersuites_get")
            self._rustls_default_crypto_provider_random = _try_resolve[rustls_result](
                self.lib, "rustls_default_crypto_provider_random"
            )
            self._rustls_server_config_builder_new = _try_resolve[
                Optional[MutExternalPointer[rustls_server_config_builder]]
            ](self.lib, "rustls_server_config_builder_new")
            self._rustls_web_pki_client_cert_verifier_builder_new = _try_resolve[
                Optional[MutExternalPointer[rustls_web_pki_client_cert_verifier_builder]]
            ](self.lib, "rustls_web_pki_client_cert_verifier_builder_new")
            self._rustls_web_pki_server_cert_verifier_builder_new = _try_resolve[
                Optional[MutExternalPointer[rustls_web_pki_server_cert_verifier_builder]]
            ](self.lib, "rustls_web_pki_server_cert_verifier_builder_new")
            self._rustls_platform_server_cert_verifier = _try_resolve[rustls_result](
                self.lib, "rustls_platform_server_cert_verifier"
            )
            self._rustls_platform_server_cert_verifier_with_provider = _try_resolve[
                Optional[MutExternalPointer[rustls_server_cert_verifier]]
            ](self.lib, "rustls_platform_server_cert_verifier_with_provider")
        except e:
            os.abort(String(t"Failed to load the rustls-ffi library: {e}"))
