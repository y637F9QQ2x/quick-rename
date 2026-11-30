"""Binary Ninja entry point for Quick Rename.

Binary Ninja imports this folder as a package under a name it chooses, so every
import below is relative.
"""

try:
    from .quick_rename.plugin import register as _r

    _r()
except ImportError:
    pass
