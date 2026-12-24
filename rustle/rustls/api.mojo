"""The process-global handle to the rustls-ffi library."""
from rustle.rustls.handle import rustls_handle
from rustle.rustls.types import RUSTLS_LINK_STATIC, MutExternalPointer
from std.ffi import _get_global
from std.memory.alloc import unsafe_alloc


def _init_global() -> Optional[MutExternalPointer[NoneType]]:
    var ptr = unsafe_alloc[rustls_handle](1)
    ptr.unsafe_write(rustls_handle())
    return ptr.unsafe_bitcast[NoneType]()


def _destroy_global(lib: Optional[MutExternalPointer[NoneType]]):
    if lib:
        var p = lib.value().unsafe_bitcast[rustls_handle]()
        p.unsafe_deinit_pointee()
        p.unsafe_free()


@always_inline
def rustls() -> ref[MutUntrackedOrigin] rustls_handle:
    """Initializes or gets the global rustls handle.

    DO NOT FREE THE POINTER MANUALLY. It will be freed automatically on program exit.

    Returns:
        A reference to the global rustls handle.
    """
    comptime assert not RUSTLS_LINK_STATIC, (
        "rustls() loads librustls with dlopen and must not be reached when built with -D RUSTLS_STATIC;"
        " call the symbol with external_call instead"
    )
    return _get_global["rustls", _init_global, _destroy_global]().value().unsafe_bitcast[rustls_handle]()[]
