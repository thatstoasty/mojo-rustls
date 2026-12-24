"""Pointer types and link settings shared by the `rustls.h` bindings."""
from std.sys import size_of
from std.sys.defines import is_defined


comptime RUSTLS_LINK_STATIC = is_defined["RUSTLS_STATIC"]()
"""Whether rustls-ffi is linked into the binary instead of loaded at runtime.

Set with ``mojo build -D RUSTLS_STATIC -Xlinker /path/to/librustls.a``. Every C call is then
an ``external_call`` resolved by the linker, and ``rustls()`` (the ``dlopen`` handle) is never
used. A function the archive was built without (such as ``rustls_ring_crypto_provider``) fails
at link time if called, rather than raising ``FunctionUnavailableError`` at runtime.

``mojo run`` cannot link an archive. Use ``mojo build`` with this flag.
"""


comptime ImmExternalPointer[type: AnyType] = ImmPointer[
    type, origin=ImmUntrackedOrigin, address_space=AddressSpace.generic, ...
]
"""Immutable External Pointer. This points to data owned by rustls and should not be modified by Mojo code.

Parameters:
    type: The type of the data the pointer points to.
"""
comptime MutExternalPointer[type: AnyType] = MutPointer[
    type, origin=MutUntrackedOrigin, address_space=AddressSpace.generic, ...
]
"""Mutable External Pointer. This points to data owned by rustls and may be modified by Mojo code.

Parameters:
    type: The type of the data the pointer points to.
"""


@always_inline
def _c_fn_ptr[F: TrivialRegisterPassable, //](f: Optional[F]) -> Optional[MutExternalPointer[NoneType]]:
    """Converts a nullable C callback to a nullable `void *`, which is how C receives it.

    An `Optional` of a function type must not be passed to C directly. Unlike an `Optional` of a
    `Pointer`, where `None` is the null pointer, it is a function pointer and a separate flag, so
    C would receive garbage.

    Parameters:
        F: The callback's function type.

    Args:
        f: The callback, or `None`.

    Returns:
        The callback's address, or `None`.
    """
    comptime assert size_of[F]() == size_of[Int](), "_c_fn_ptr takes a C function pointer"
    guard case .some(callback) = f else:
        return None
    var fn_ptr = callback
    return Pointer(to=fn_ptr).unsafe_bitcast[Optional[MutExternalPointer[NoneType]]]()[]


@fieldwise_init
struct FunctionUnavailableError(Copyable, Writable):
    """An optional rustls-ffi function is missing from the loaded librustls.

    Functions that are deprecated or depend on the Cargo features rustls-ffi was built with may be
    left out of the library.
    """

    var name: StaticString
    """The C function name, e.g. `"rustls_ring_crypto_provider"`."""

    def write_to(self, mut writer: Some[Writer]):
        """Writes a description of the error.

        Args:
            writer: The writer to write to.
        """
        writer.write(
            self.name,
            " is not available in the loaded librustls: it was left out by the Cargo features the library was",
            " built with, or its version does not have it.",
        )
