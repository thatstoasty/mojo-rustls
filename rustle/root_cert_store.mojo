"""Root certificate stores: the certificate authorities a verifier trusts."""
from rustle.error import RustlsError, raise_if_error
from rustle.rustls.root_cert_store import (
    rustls_root_cert_store,
    rustls_root_cert_store_builder,
    rustls_root_cert_store_builder_add_pem,
    rustls_root_cert_store_builder_build,
    rustls_root_cert_store_builder_free,
    rustls_root_cert_store_builder_load_roots_from_file,
    rustls_root_cert_store_builder_new,
    rustls_root_cert_store_free,
)
from rustle.rustls.types import ImmExternalPointer, MutExternalPointer
from std.ffi import c_size_t
from std.pathlib import Path


struct RootCertStore(Movable):
    """A set of trusted root certificates. Build one with `RootCertStoreBuilder`."""

    var _handle: ImmExternalPointer[rustls_root_cert_store]
    """The underlying store."""

    def __init__(out self, *, unsafe_handle: ImmExternalPointer[rustls_root_cert_store]):
        """Takes ownership of a store.

        Args:
            unsafe_handle: The store. Nothing else may free it.
        """
        self._handle = unsafe_handle

    def __deinit__(deinit self):
        """Releases the store."""
        rustls_root_cert_store_free(self._handle)

    @staticmethod
    def from_file(path: Path) raises RustlsError -> Self:
        """Creates a store with the certificates in a PEM file.

        Args:
            path: The path of the file.

        Returns:
            The store.

        Raises:
            RustlsError: If the file cannot be read, has no certificates, or has an invalid one.
        """
        var builder = RootCertStoreBuilder()
        builder.add_file(path)
        return builder^.build()

    @staticmethod
    def from_pem(pem: ImmSpan[UInt8, _]) raises RustlsError -> Self:
        """Creates a store with PEM-encoded certificates.

        Args:
            pem: The PEM data.

        Returns:
            The store.

        Raises:
            RustlsError: If the data has no certificates, or has an invalid one.
        """
        var builder = RootCertStoreBuilder()
        builder.add_pem(pem)
        return builder^.build()


struct RootCertStoreBuilder(Movable):
    """Collects root certificates into a `RootCertStore`."""

    var _handle: MutExternalPointer[rustls_root_cert_store_builder]
    """The underlying builder."""

    def __init__(out self):
        """Creates a builder with no certificates."""
        # rustls only returns null here if it panics.
        self._handle = rustls_root_cert_store_builder_new().value()

    def __deinit__(deinit self):
        """Releases the builder."""
        rustls_root_cert_store_builder_free(self._handle)

    def add_pem(mut self, pem: ImmSpan[UInt8, _], strict: Bool = True) raises RustlsError:
        """Adds PEM-encoded certificates.

        Args:
            pem: The PEM data. It may hold several certificates.
            strict: Whether to fail on a certificate that cannot be parsed, instead of skipping it.

        Raises:
            RustlsError: If `strict` is set and the data has no certificates or an invalid one.
        """
        raise_if_error(
            rustls_root_cert_store_builder_add_pem(self._handle, pem.unsafe_ptr(), c_size_t(len(pem)), strict)
        )

    def add_file(mut self, path: Path, strict: Bool = True) raises RustlsError:
        """Adds the certificates in a PEM file.

        Args:
            path: The path of the file.
            strict: Whether to fail on a certificate that cannot be parsed, instead of skipping it.

        Raises:
            RustlsError: If the file cannot be read, or if `strict` is set and it has no certificates or an invalid one.
        """
        var filename = String(path)
        raise_if_error(
            rustls_root_cert_store_builder_load_roots_from_file(self._handle, filename.as_c_string_span().ptr(), strict)
        )

    def build(deinit self) raises RustlsError -> RootCertStore:
        """Builds the store.

        Returns:
            The store.

        Raises:
            RustlsError: If the store cannot be built.
        """
        var store = Optional[ImmExternalPointer[rustls_root_cert_store]](None)
        var result = rustls_root_cert_store_builder_build(self._handle, Pointer(to=store))
        rustls_root_cert_store_builder_free(self._handle)
        raise_if_error(result)
        return RootCertStore(unsafe_handle=store.value())
