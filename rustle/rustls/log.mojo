"""Logging."""
from rustle.rustls.api import rustls
from rustle.rustls.slice import rustls_str
from rustle.rustls.types import RUSTLS_LINK_STATIC, ImmExternalPointer, MutExternalPointer
from std.ffi import c_size_t, external_call


comptime rustls_log_level = c_size_t
"""Numeric representation of a log level.

Passed as a field of the `rustls_log_params` passed to a log callback.
Use with `rustls_log_level_str` to convert to a string label.
"""


@fieldwise_init
struct rustls_log_params(Copyable):
    """Parameter structure passed to a `rustls_log_callback`."""

    var level: rustls_log_level
    """The level of the message."""
    var message: rustls_str
    """The message."""


comptime rustls_log_callback = def(Optional[MutExternalPointer[NoneType]], ImmExternalPointer[rustls_log_params]) abi(
    "C"
) thin
"""A callback that is invoked for messages logged by rustls.

`params` and the message it references are borrowed and valid only for the duration of the
callback. `userdata` is the value set with `rustls_connection_set_userdata`.
"""


def rustls_log_level_str(level: rustls_log_level) -> rustls_str:
    """Return a `rustls_str` containing the stringified version of a log level.

    The returned string has static lifetime and does not need to be freed.

    Args:
        level: The log level.

    Returns:
        The name of the log level.
    """
    comptime if RUSTLS_LINK_STATIC:
        return external_call["rustls_log_level_str", rustls_str](level)
    else:
        return rustls()._rustls_log_level_str(level)
