"""Test configuration: the fake ``binaryninja`` package must win over any real one.

The fake's directory goes to the front of ``sys.path`` and any already imported
``binaryninja`` modules are dropped before anything imports the plugin.  The
repository root follows, so the tests can import ``quick_rename`` directly.
"""

from __future__ import annotations

import os
import sys

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
REPO_ROOT = os.path.dirname(TESTS_DIR)
FAKE_DIR = os.path.join(TESTS_DIR, "fake_binaryninja")

for _path in (REPO_ROOT, FAKE_DIR, TESTS_DIR):
    while _path in sys.path:
        sys.path.remove(_path)
    sys.path.insert(0, _path)
for _name in [name for name in sys.modules if name == "binaryninja" or name.startswith("binaryninja.")]:
    del sys.modules[_name]

import binaryninja  # noqa: E402  (the fake, by construction)
import pytest  # noqa: E402

assert getattr(binaryninja, "FAKE", False), "the real binaryninja module was imported"
assert os.path.dirname(os.path.dirname(os.path.abspath(binaryninja.__file__))) == FAKE_DIR


@pytest.fixture(autouse=True)
def _fresh_fake_api():
    """Every test starts with an empty fake API state, an empty signature-file cache and no notes shown."""
    from quick_rename import bn_adapter, plugin

    binaryninja.reset()
    bn_adapter.clear_signature_cache()
    plugin.forget_shown_notes()
    yield
    binaryninja.reset()
    bn_adapter.clear_signature_cache()
    plugin.forget_shown_notes()


@pytest.fixture
def bn():
    return binaryninja
