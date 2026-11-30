"""The examples in the core's docstrings are true."""

from __future__ import annotations

import doctest
import importlib

import pytest

MODULES = [
    "quick_rename.core.detector",
    "quick_rename.core.naming",
    "quick_rename.core.signatures",
    "quick_rename.core.rules",
    "quick_rename.core.reader",
    "quick_rename.core.models",
]


@pytest.mark.parametrize("name", MODULES)
def test_docstring_examples(name):
    module = importlib.import_module(name)
    failures, _ = doctest.testmod(module, optionflags=doctest.ELLIPSIS, verbose=False)
    assert failures == 0


def test_the_examples_exist():
    found = sum(doctest.testmod(importlib.import_module(name), verbose=False).attempted for name in MODULES)
    assert found >= 16
