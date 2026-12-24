"""Session storage callbacks."""
from rustle.rustls.slice import rustls_slice_bytes
from rustle.rustls.types import ImmExternalPointer, MutExternalPointer
from std.ffi import c_int, c_size_t


comptime rustls_session_store_userdata = Optional[MutExternalPointer[NoneType]]
"""Any context information the callback will receive when invoked."""


comptime rustls_session_store_get_callback = def(
    rustls_session_store_userdata,
    ImmExternalPointer[rustls_slice_bytes],
    c_int,
    MutExternalPointer[UInt8],
    c_size_t,
    MutExternalPointer[c_size_t],
) abi("C") thin -> UInt32
"""Prototype of a callback that can be installed by the application at the
`rustls_server_config` or `rustls_client_config`.

This callback will be invoked by a TLS session when looking up the data
for a TLS session ID.

`userdata` will be supplied based on `rustls_connection_set_userdata`.

The `buf` points to `count` consecutive bytes where the
callback is expected to copy the result to. The number of copied bytes
needs to be written to `out_n`. The callback should not read any
data from `buf`.

If the value to copy is larger than `count`, the callback should never
do a partial copy but instead remove the value from its store and
act as if it was never found.

The callback should return `RUSTLS_RESULT_OK` to indicate that a value was
retrieved and written in its entirety into `buf`, or `RUSTLS_RESULT_NOT_FOUND`
if no session was retrieved.

When `remove_after` is nonzero, the returned data needs to be removed
from the store.

**Notes:**

- The passed-in `key` and `buf` are only valid during the callback invocation.
- Callbacks shared by several sessions through a common config must be thread-safe.
"""


comptime rustls_session_store_put_callback = def(
    rustls_session_store_userdata, ImmExternalPointer[rustls_slice_bytes], ImmExternalPointer[rustls_slice_bytes]
) abi("C") thin -> UInt32
"""Prototype of a callback that can be installed by the application at the
`rustls_server_config` or `rustls_client_config`.

This callback will be invoked when a resumable TLS session has been created and a session ID
has either been sent to the client or received from the server.

`userdata` will be supplied based on `rustls_connection_set_userdata`.

The callback should return `RUSTLS_RESULT_OK` to indicate that a value was
successfully stored, or `RUSTLS_RESULT_IO` on failure.

**Notes:**

- The passed-in `key` and `val` are only valid during the callback invocation.
- Callbacks shared by several sessions through a common config must be thread-safe.
"""
