"""Binary Ninja entry point for Quick Rename.

Binary Ninja imports this folder as a package under a name it chooses, so every
import below is relative.  Only a missing Binary Ninja API (importing the folder
outside Binary Ninja) is ignored; any other import error is a real bug and is raised.
"""

try:
    from .quick_rename.plugin import register as _r

    _r()
except ImportError as _exc:
    if __package__ and (_exc.name or "").partition(".")[0] != "binaryninja":
        raise
