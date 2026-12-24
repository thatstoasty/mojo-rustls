"""Loads the installed librustls and checks its version. Run by the recipe's tests."""

import ctypes
import os
import sys


class RustlsStr(ctypes.Structure):
    _fields_ = [("data", ctypes.c_char_p), ("len", ctypes.c_size_t)]


extension = "dylib" if sys.platform == "darwin" else "so"
lib = ctypes.CDLL(os.path.join(os.environ["PREFIX"], "lib", f"librustls.{extension}"))

lib.rustls_version.restype = RustlsStr
result = lib.rustls_version()
version = ctypes.string_at(result.data, result.len).decode()
print(version)
assert version.startswith(f"rustls-ffi/{sys.argv[1]}/"), version

lib.rustls_aws_lc_rs_crypto_provider.restype = ctypes.c_void_p
assert lib.rustls_aws_lc_rs_crypto_provider(), "no aws-lc-rs crypto provider"
