"""Exceptions raised by the Quick Rename core.

Every error the core raises on bad input derives from :class:`QuickRenameError`,
so callers never have to catch ``IndexError``, ``struct.error``,
``RecursionError`` or ``MemoryError`` coming out of a parser.
"""

from __future__ import annotations

__all__ = ["ModelError", "ParseError", "QuickRenameError"]


class QuickRenameError(Exception):
    """Base class of every error raised by the Quick Rename core."""


class ModelError(QuickRenameError, ValueError):
    """A model object (expression, function model, signature) was built from invalid values."""


class ParseError(QuickRenameError, ValueError):
    """Input data could not be parsed.

    ``line`` and ``column`` are 1-based positions in text input and ``offset`` is
    a 0-based byte offset in binary input; each is ``None`` when unknown.
    """

    def __init__(
        self,
        message: str,
        *,
        line: int | None = None,
        column: int | None = None,
        offset: int | None = None,
    ) -> None:
        self.message = message
        self.line = line
        self.column = column
        self.offset = offset
        super().__init__(self._render())

    def _render(self) -> str:
        if self.line is not None and self.column is not None:
            return f"line {self.line}, column {self.column}: {self.message}"
        if self.line is not None:
            return f"line {self.line}: {self.message}"
        if self.offset is not None:
            return f"offset {self.offset}: {self.message}"
        return self.message
