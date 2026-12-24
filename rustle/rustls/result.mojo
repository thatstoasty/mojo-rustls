"""Result codes."""
from rustle.rustls.api import rustls
from rustle.rustls.types import RUSTLS_LINK_STATIC
from std.ffi import c_char, c_size_t, c_uint, external_call


comptime rustls_result = UInt32
"""Numeric error codes returned from rustls-ffi API functions."""


comptime RUSTLS_RESULT_OK: rustls_result = 7000
"""Rustls Result Code: Success."""
comptime RUSTLS_RESULT_IO: rustls_result = 7001
"""Rustls Result Code: IO."""
comptime RUSTLS_RESULT_NULL_PARAMETER: rustls_result = 7002
"""Rustls Result Code: Null parameter."""
comptime RUSTLS_RESULT_INVALID_DNS_NAME_ERROR: rustls_result = 7003
"""Rustls Result Code: Invalid DNS name error."""
comptime RUSTLS_RESULT_PANIC: rustls_result = 7004
"""Rustls Result Code: Panic."""
comptime RUSTLS_RESULT_CERTIFICATE_PARSE_ERROR: rustls_result = 7005
"""Rustls Result Code: Certificate parse error."""
comptime RUSTLS_RESULT_PRIVATE_KEY_PARSE_ERROR: rustls_result = 7006
"""Rustls Result Code: Private key parse error."""
comptime RUSTLS_RESULT_INSUFFICIENT_SIZE: rustls_result = 7007
"""Rustls Result Code: Insufficient size."""
comptime RUSTLS_RESULT_NOT_FOUND: rustls_result = 7008
"""Rustls Result Code: Not found."""
comptime RUSTLS_RESULT_INVALID_PARAMETER: rustls_result = 7009
"""Rustls Result Code: Invalid parameter."""
comptime RUSTLS_RESULT_UNEXPECTED_EOF: rustls_result = 7010
"""Rustls Result Code: Unexpected eof."""
comptime RUSTLS_RESULT_PLAINTEXT_EMPTY: rustls_result = 7011
"""Rustls Result Code: Plaintext empty."""
comptime RUSTLS_RESULT_ACCEPTOR_NOT_READY: rustls_result = 7012
"""Rustls Result Code: Acceptor not ready."""
comptime RUSTLS_RESULT_ALREADY_USED: rustls_result = 7013
"""Rustls Result Code: Already used."""
comptime RUSTLS_RESULT_CERTIFICATE_REVOCATION_LIST_PARSE_ERROR: rustls_result = 7014
"""Rustls Result Code: Certificate revocation list parse error."""
comptime RUSTLS_RESULT_NO_SERVER_CERT_VERIFIER: rustls_result = 7015
"""Rustls Result Code: No server cert verifier."""
comptime RUSTLS_RESULT_NO_DEFAULT_CRYPTO_PROVIDER: rustls_result = 7016
"""Rustls Result Code: No default crypto provider."""
comptime RUSTLS_RESULT_GET_RANDOM_FAILED: rustls_result = 7017
"""Rustls Result Code: Get random failed."""
comptime RUSTLS_RESULT_NO_CERT_RESOLVER: rustls_result = 7018
"""Rustls Result Code: No cert resolver."""
comptime RUSTLS_RESULT_HPKE_ERROR: rustls_result = 7019
"""Rustls Result Code: HPKE error."""
comptime RUSTLS_RESULT_BUILDER_INCOMPATIBLE_TLS_VERSIONS: rustls_result = 7020
"""Rustls Result Code: Builder incompatible TLS versions."""
comptime RUSTLS_RESULT_NO_CERTIFICATES_PRESENTED: rustls_result = 7101
"""Rustls Result Code: No certificates presented."""
comptime RUSTLS_RESULT_DECRYPT_ERROR: rustls_result = 7102
"""Rustls Result Code: Decrypt error."""
comptime RUSTLS_RESULT_FAILED_TO_GET_CURRENT_TIME: rustls_result = 7103
"""Rustls Result Code: Failed to get current time."""
comptime RUSTLS_RESULT_FAILED_TO_GET_RANDOM_BYTES: rustls_result = 7113
"""Rustls Result Code: Failed to get random bytes."""
comptime RUSTLS_RESULT_HANDSHAKE_NOT_COMPLETE: rustls_result = 7104
"""Rustls Result Code: Handshake not complete."""
comptime RUSTLS_RESULT_PEER_SENT_OVERSIZED_RECORD: rustls_result = 7105
"""Rustls Result Code: Peer sent oversized record."""
comptime RUSTLS_RESULT_NO_APPLICATION_PROTOCOL: rustls_result = 7106
"""Rustls Result Code: No application protocol."""
comptime RUSTLS_RESULT_BAD_MAX_FRAGMENT_SIZE: rustls_result = 7114
"""Rustls Result Code: Bad max fragment size."""
comptime RUSTLS_RESULT_UNSUPPORTED_NAME_TYPE: rustls_result = 7115
"""Rustls Result Code: Unsupported name type."""
comptime RUSTLS_RESULT_ENCRYPT_ERROR: rustls_result = 7116
"""Rustls Result Code: Encrypt error."""
comptime RUSTLS_RESULT_CERT_ENCODING_BAD: rustls_result = 7121
"""Rustls Result Code: Cert encoding bad."""
comptime RUSTLS_RESULT_CERT_EXPIRED: rustls_result = 7122
"""Rustls Result Code: Cert expired."""
comptime RUSTLS_RESULT_CERT_NOT_YET_VALID: rustls_result = 7123
"""Rustls Result Code: Cert not yet valid."""
comptime RUSTLS_RESULT_CERT_REVOKED: rustls_result = 7124
"""Rustls Result Code: Cert revoked."""
comptime RUSTLS_RESULT_CERT_UNHANDLED_CRITICAL_EXTENSION: rustls_result = 7125
"""Rustls Result Code: Cert unhandled critical extension."""
comptime RUSTLS_RESULT_CERT_UNKNOWN_ISSUER: rustls_result = 7126
"""Rustls Result Code: Cert unknown issuer."""
comptime RUSTLS_RESULT_CERT_BAD_SIGNATURE: rustls_result = 7127
"""Rustls Result Code: Cert bad signature."""
comptime RUSTLS_RESULT_CERT_NOT_VALID_FOR_NAME: rustls_result = 7128
"""Rustls Result Code: Cert not valid for name."""
comptime RUSTLS_RESULT_CERT_INVALID_PURPOSE: rustls_result = 7129
"""Rustls Result Code: Cert invalid purpose."""
comptime RUSTLS_RESULT_CERT_APPLICATION_VERIFICATION_FAILURE: rustls_result = 7130
"""Rustls Result Code: Cert application verification failure."""
comptime RUSTLS_RESULT_CERT_OTHER_ERROR: rustls_result = 7131
"""Rustls Result Code: Cert other error."""
comptime RUSTLS_RESULT_CERT_UNKNOWN_REVOCATION_STATUS: rustls_result = 7154
"""Rustls Result Code: Cert unknown revocation status."""
comptime RUSTLS_RESULT_CERT_EXPIRED_REVOCATION_LIST: rustls_result = 7156
"""Rustls Result Code: Cert expired revocation list."""
comptime RUSTLS_RESULT_CERT_UNSUPPORTED_SIGNATURE_ALGORITHM: rustls_result = 7157
"""Rustls Result Code: Cert unsupported signature algorithm."""
comptime RUSTLS_RESULT_MESSAGE_HANDSHAKE_PAYLOAD_TOO_LARGE: rustls_result = 7133
"""Rustls Result Code: Message handshake payload too large."""
comptime RUSTLS_RESULT_MESSAGE_INVALID_CCS: rustls_result = 7134
"""Rustls Result Code: Message invalid CCS."""
comptime RUSTLS_RESULT_MESSAGE_INVALID_CONTENT_TYPE: rustls_result = 7135
"""Rustls Result Code: Message invalid content type."""
comptime RUSTLS_RESULT_MESSAGE_INVALID_CERT_STATUS_TYPE: rustls_result = 7136
"""Rustls Result Code: Message invalid cert status type."""
comptime RUSTLS_RESULT_MESSAGE_INVALID_CERT_REQUEST: rustls_result = 7137
"""Rustls Result Code: Message invalid cert request."""
comptime RUSTLS_RESULT_MESSAGE_INVALID_DH_PARAMS: rustls_result = 7138
"""Rustls Result Code: Message invalid DH params."""
comptime RUSTLS_RESULT_MESSAGE_INVALID_EMPTY_PAYLOAD: rustls_result = 7139
"""Rustls Result Code: Message invalid empty payload."""
comptime RUSTLS_RESULT_MESSAGE_INVALID_KEY_UPDATE: rustls_result = 7140
"""Rustls Result Code: Message invalid key update."""
comptime RUSTLS_RESULT_MESSAGE_INVALID_SERVER_NAME: rustls_result = 7141
"""Rustls Result Code: Message invalid server name."""
comptime RUSTLS_RESULT_MESSAGE_TOO_LARGE: rustls_result = 7142
"""Rustls Result Code: Message too large."""
comptime RUSTLS_RESULT_MESSAGE_TOO_SHORT: rustls_result = 7143
"""Rustls Result Code: Message too short."""
comptime RUSTLS_RESULT_MESSAGE_MISSING_DATA: rustls_result = 7144
"""Rustls Result Code: Message missing data."""
comptime RUSTLS_RESULT_MESSAGE_MISSING_KEY_EXCHANGE: rustls_result = 7145
"""Rustls Result Code: Message missing key exchange."""
comptime RUSTLS_RESULT_MESSAGE_NO_SIGNATURE_SCHEMES: rustls_result = 7146
"""Rustls Result Code: Message no signature schemes."""
comptime RUSTLS_RESULT_MESSAGE_TRAILING_DATA: rustls_result = 7147
"""Rustls Result Code: Message trailing data."""
comptime RUSTLS_RESULT_MESSAGE_UNEXPECTED_MESSAGE: rustls_result = 7148
"""Rustls Result Code: Message unexpected message."""
comptime RUSTLS_RESULT_MESSAGE_UNKNOWN_PROTOCOL_VERSION: rustls_result = 7149
"""Rustls Result Code: Message unknown protocol version."""
comptime RUSTLS_RESULT_MESSAGE_UNSUPPORTED_COMPRESSION: rustls_result = 7150
"""Rustls Result Code: Message unsupported compression."""
comptime RUSTLS_RESULT_MESSAGE_UNSUPPORTED_CURVE_TYPE: rustls_result = 7151
"""Rustls Result Code: Message unsupported curve type."""
comptime RUSTLS_RESULT_MESSAGE_UNSUPPORTED_KEY_EXCHANGE_ALGORITHM: rustls_result = 7152
"""Rustls Result Code: Message unsupported key exchange algorithm."""
comptime RUSTLS_RESULT_MESSAGE_INVALID_OTHER: rustls_result = 7153
"""Rustls Result Code: Message invalid other."""
comptime RUSTLS_RESULT_MESSAGE_CERTIFICATE_PAYLOAD_TOO_LARGE: rustls_result = 7155
"""Rustls Result Code: Message certificate payload too large."""
comptime RUSTLS_RESULT_PEER_INCOMPATIBLE_ERROR: rustls_result = 7107
"""Rustls Result Code: Peer incompatible error."""
comptime RUSTLS_RESULT_PEER_MISBEHAVED_ERROR: rustls_result = 7108
"""Rustls Result Code: Peer misbehaved error."""
comptime RUSTLS_RESULT_INAPPROPRIATE_MESSAGE: rustls_result = 7109
"""Rustls Result Code: Inappropriate message."""
comptime RUSTLS_RESULT_INAPPROPRIATE_HANDSHAKE_MESSAGE: rustls_result = 7110
"""Rustls Result Code: Inappropriate handshake message."""
comptime RUSTLS_RESULT_GENERAL: rustls_result = 7112
"""Rustls Result Code: General."""
comptime RUSTLS_RESULT_ALERT_CLOSE_NOTIFY: rustls_result = 7200
"""Rustls Result Code: Alert close notify."""
comptime RUSTLS_RESULT_ALERT_UNEXPECTED_MESSAGE: rustls_result = 7201
"""Rustls Result Code: Alert unexpected message."""
comptime RUSTLS_RESULT_ALERT_BAD_RECORD_MAC: rustls_result = 7202
"""Rustls Result Code: Alert bad record MAC."""
comptime RUSTLS_RESULT_ALERT_DECRYPTION_FAILED: rustls_result = 7203
"""Rustls Result Code: Alert decryption failed."""
comptime RUSTLS_RESULT_ALERT_RECORD_OVERFLOW: rustls_result = 7204
"""Rustls Result Code: Alert record overflow."""
comptime RUSTLS_RESULT_ALERT_DECOMPRESSION_FAILURE: rustls_result = 7205
"""Rustls Result Code: Alert decompression failure."""
comptime RUSTLS_RESULT_ALERT_HANDSHAKE_FAILURE: rustls_result = 7206
"""Rustls Result Code: Alert handshake failure."""
comptime RUSTLS_RESULT_ALERT_NO_CERTIFICATE: rustls_result = 7207
"""Rustls Result Code: Alert no certificate."""
comptime RUSTLS_RESULT_ALERT_BAD_CERTIFICATE: rustls_result = 7208
"""Rustls Result Code: Alert bad certificate."""
comptime RUSTLS_RESULT_ALERT_UNSUPPORTED_CERTIFICATE: rustls_result = 7209
"""Rustls Result Code: Alert unsupported certificate."""
comptime RUSTLS_RESULT_ALERT_CERTIFICATE_REVOKED: rustls_result = 7210
"""Rustls Result Code: Alert certificate revoked."""
comptime RUSTLS_RESULT_ALERT_CERTIFICATE_EXPIRED: rustls_result = 7211
"""Rustls Result Code: Alert certificate expired."""
comptime RUSTLS_RESULT_ALERT_CERTIFICATE_UNKNOWN: rustls_result = 7212
"""Rustls Result Code: Alert certificate unknown."""
comptime RUSTLS_RESULT_ALERT_ILLEGAL_PARAMETER: rustls_result = 7213
"""Rustls Result Code: Alert illegal parameter."""
comptime RUSTLS_RESULT_ALERT_UNKNOWN_CA: rustls_result = 7214
"""Rustls Result Code: Alert unknown CA."""
comptime RUSTLS_RESULT_ALERT_ACCESS_DENIED: rustls_result = 7215
"""Rustls Result Code: Alert access denied."""
comptime RUSTLS_RESULT_ALERT_DECODE_ERROR: rustls_result = 7216
"""Rustls Result Code: Alert decode error."""
comptime RUSTLS_RESULT_ALERT_DECRYPT_ERROR: rustls_result = 7217
"""Rustls Result Code: Alert decrypt error."""
comptime RUSTLS_RESULT_ALERT_EXPORT_RESTRICTION: rustls_result = 7218
"""Rustls Result Code: Alert export restriction."""
comptime RUSTLS_RESULT_ALERT_PROTOCOL_VERSION: rustls_result = 7219
"""Rustls Result Code: Alert protocol version."""
comptime RUSTLS_RESULT_ALERT_INSUFFICIENT_SECURITY: rustls_result = 7220
"""Rustls Result Code: Alert insufficient security."""
comptime RUSTLS_RESULT_ALERT_INTERNAL_ERROR: rustls_result = 7221
"""Rustls Result Code: Alert internal error."""
comptime RUSTLS_RESULT_ALERT_INAPPROPRIATE_FALLBACK: rustls_result = 7222
"""Rustls Result Code: Alert inappropriate fallback."""
comptime RUSTLS_RESULT_ALERT_USER_CANCELED: rustls_result = 7223
"""Rustls Result Code: Alert user canceled."""
comptime RUSTLS_RESULT_ALERT_NO_RENEGOTIATION: rustls_result = 7224
"""Rustls Result Code: Alert no renegotiation."""
comptime RUSTLS_RESULT_ALERT_MISSING_EXTENSION: rustls_result = 7225
"""Rustls Result Code: Alert missing extension."""
comptime RUSTLS_RESULT_ALERT_UNSUPPORTED_EXTENSION: rustls_result = 7226
"""Rustls Result Code: Alert unsupported extension."""
comptime RUSTLS_RESULT_ALERT_CERTIFICATE_UNOBTAINABLE: rustls_result = 7227
"""Rustls Result Code: Alert certificate unobtainable."""
comptime RUSTLS_RESULT_ALERT_UNRECOGNISED_NAME: rustls_result = 7228
"""Rustls Result Code: Alert unrecognised name."""
comptime RUSTLS_RESULT_ALERT_BAD_CERTIFICATE_STATUS_RESPONSE: rustls_result = 7229
"""Rustls Result Code: Alert bad certificate status response."""
comptime RUSTLS_RESULT_ALERT_BAD_CERTIFICATE_HASH_VALUE: rustls_result = 7230
"""Rustls Result Code: Alert bad certificate hash value."""
comptime RUSTLS_RESULT_ALERT_UNKNOWN_PSK_IDENTITY: rustls_result = 7231
"""Rustls Result Code: Alert unknown PSK identity."""
comptime RUSTLS_RESULT_ALERT_CERTIFICATE_REQUIRED: rustls_result = 7232
"""Rustls Result Code: Alert certificate required."""
comptime RUSTLS_RESULT_ALERT_NO_APPLICATION_PROTOCOL: rustls_result = 7233
"""Rustls Result Code: Alert no application protocol."""
comptime RUSTLS_RESULT_ALERT_UNKNOWN: rustls_result = 7234
"""Rustls Result Code: Alert unknown."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_BAD_SIGNATURE: rustls_result = 7400
"""Rustls Result Code: Cert revocation list bad signature."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_INVALID_CRL_NUMBER: rustls_result = 7401
"""Rustls Result Code: Cert revocation list invalid CRL number."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_INVALID_REVOKED_CERT_SERIAL_NUMBER: rustls_result = 7402
"""Rustls Result Code: Cert revocation list invalid revoked cert serial number."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_ISSUER_INVALID_FOR_CRL: rustls_result = 7403
"""Rustls Result Code: Cert revocation list issuer invalid for CRL."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_OTHER_ERROR: rustls_result = 7404
"""Rustls Result Code: Cert revocation list other error."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_PARSE_ERROR: rustls_result = 7405
"""Rustls Result Code: Cert revocation list parse error."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_UNSUPPORTED_CRL_VERSION: rustls_result = 7406
"""Rustls Result Code: Cert revocation list unsupported CRL version."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_UNSUPPORTED_CRITICAL_EXTENSION: rustls_result = 7407
"""Rustls Result Code: Cert revocation list unsupported critical extension."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_UNSUPPORTED_DELTA_CRL: rustls_result = 7408
"""Rustls Result Code: Cert revocation list unsupported delta CRL."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_UNSUPPORTED_INDIRECT_CRL: rustls_result = 7409
"""Rustls Result Code: Cert revocation list unsupported indirect CRL."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_UNSUPPORTED_REVOCATION_REASON: rustls_result = 7410
"""Rustls Result Code: Cert revocation list unsupported revocation reason."""
comptime RUSTLS_RESULT_CERT_REVOCATION_LIST_UNSUPPORTED_SIGNATURE_ALGORITHM: rustls_result = 7411
"""Rustls Result Code: Cert revocation list unsupported signature algorithm."""
comptime RUSTLS_RESULT_CLIENT_CERT_VERIFIER_BUILDER_NO_ROOT_ANCHORS: rustls_result = 7500
"""Rustls Result Code: Client cert verifier builder no root anchors."""
comptime RUSTLS_RESULT_INCONSISTENT_KEYS_KEYS_MISMATCH: rustls_result = 7600
"""Rustls Result Code: Inconsistent keys keys mismatch."""
comptime RUSTLS_RESULT_INCONSISTENT_KEYS_UNKNOWN: rustls_result = 7601
"""Rustls Result Code: Inconsistent keys unknown."""
comptime RUSTLS_RESULT_INVALID_ENCRYPTED_CLIENT_HELLO_INVALID_CONFIG_LIST: rustls_result = 7700
"""Rustls Result Code: Invalid encrypted client hello invalid config list."""
comptime RUSTLS_RESULT_INVALID_ENCRYPTED_CLIENT_HELLO_NO_COMPATIBLE_CONFIG: rustls_result = 7701
"""Rustls Result Code: Invalid encrypted client hello no compatible config."""
comptime RUSTLS_RESULT_INVALID_ENCRYPTED_CLIENT_HELLO_SNI_REQUIRED: rustls_result = 7702
"""Rustls Result Code: Invalid encrypted client hello sni required."""


def rustls_error(result: c_uint, buf: MutPointer[c_char, _], len: c_size_t, out_n: MutPointer[c_size_t, _]):
    """After a rustls function returns an error, you may call this to write a detailed error
    message into the caller-provided `buf`.

    This writes at most `len` bytes and stores the number written in `out_n`. If the full
    message is longer than `len`, it is truncated. The output is UTF-8 encoded and is not
    NUL-terminated.

    If `buf` or `out_n` is NULL, this function does nothing. The caller retains ownership of
    `buf`, and the function does not retain it.

    Args:
        result: The `RUSTLS_RESULT_*` code.
        buf: The buffer to write the message to. It is not null-terminated.
        len: The size of `buf`, in bytes.
        out_n: OUT: The number of bytes written.
    """
    comptime if RUSTLS_LINK_STATIC:
        external_call["rustls_error", NoneType](result, buf, len, out_n)
    else:
        rustls()._rustls_error(result, buf, len, out_n)


def rustls_result_is_cert_error(result: c_uint) -> Bool:
    """Returns true if the `result` is a certificate-related error.

    Args:
        result: The `RUSTLS_RESULT_*` code.

    Returns:
        Whether the code is a certificate error.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_result_is_cert_error", Bool](result)
    else:
        return rustls()._rustls_result_is_cert_error(result)
