"""Key logging callbacks."""
from rustle.rustls.slice import rustls_str
from rustle.rustls.types import ImmExternalPointer
from std.ffi import c_int, c_size_t


comptime rustls_keylog_log_callback = def(
    rustls_str, ImmExternalPointer[UInt8], c_size_t, ImmExternalPointer[UInt8], c_size_t
) abi("C") thin
"""An optional callback for logging key material.

See the documentation on `rustls_client_config_builder_set_key_log` and
`rustls_server_config_builder_set_key_log` for more information about the
lifetimes of the parameters.
"""


comptime rustls_keylog_will_log_callback = def(rustls_str) abi("C") thin -> c_int
"""An optional callback for deciding if key material will be logged.

See the documentation on `rustls_client_config_builder_set_key_log` and
`rustls_server_config_builder_set_key_log` for more information about the
lifetimes of the parameters.
"""
