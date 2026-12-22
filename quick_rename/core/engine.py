"""The rename engine: runs rules to a fixed point and resolves name conflicts.

Guarantees:

* only variables declared automatic (``Var.is_auto``) are renamed;
* new names are sanitised C identifiers of at most 64 characters that do not
  look like generated names and do not clash with any other variable, the
  function's own name, a called function's name or a global the function uses
  (clashes get ``_2``, ``_3`` ... suffixes);
* a rule that proposes the name a variable already has claims the variable:
  later rules no longer rename it (this keeps names from an earlier run stable);
* a proposal marked ``fallback`` (see :class:`~.rules.Proposal`) is held back
  until a pass gives no other name (or the last pass ran) and applied only when
  no rule named the variable meanwhile, so a weak name never beats a better one
  of a later rule, not even one that only appears in a later pass (for example
  through a copy of a variable named in an earlier pass);
* the result depends only on the model and the rules: the same input gives the
  same result, and running again on the renamed model renames nothing more once
  the run converged.

A failing rule (an exception or a malformed result) is recorded in
:attr:`RenameResult.errors` and the other rules still run.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Mapping, Optional, Sequence, Set, Tuple

from .detector import is_auto_name
from .errors import ModelError
from .models import FuncModel, GlobalRef
from .naming import strip_decorations
from .naming import NAME_MAX_LENGTH, _suffixed, sanitize_name

__all__ = ["MAX_PASSES", "Rename", "RenameEngine", "RenameResult", "Skip", "check_result", "sanitize_name"]

MAX_PASSES = 10
"""Upper bound on fixed-point passes."""

MAX_SKIPS = 1000
"""At most this many skipped proposals are recorded per run (:attr:`RenameResult.skips_truncated` tells
when more were dropped)."""

MAX_ERROR_LENGTH = 300

SKIP_UNKNOWN = "unknown variable"
SKIP_NOT_AUTO = "variable was named by a person"
SKIP_INVALID = "no usable name after sanitising"
SKIP_PLACEHOLDER = "name looks generated"
SKIP_NO_UNIQUE = "no unique name available"
SKIP_BAD_TYPE = "proposal is not a pair of strings"


MAX_EVIDENCE = 200


@dataclass(frozen=True)
class Rename:
    """``old`` (the name in the input model) becomes ``new``; ``rules`` named it, in order.

    ``evidence`` holds, for each rule, where the name came from (empty when the
    rule did not say).
    """

    old: str
    new: str
    rules: Tuple[str, ...]
    evidence: Tuple[str, ...] = field(default=(), compare=False)


@dataclass(frozen=True)
class Skip:
    """A proposal that was not applied."""

    rule: str
    var: str
    wanted: str
    reason: str


@dataclass(frozen=True)
class RenameResult:
    function: str
    renames: Tuple[Rename, ...]
    passes: int
    converged: bool
    skipped: Tuple[Skip, ...] = ()
    errors: Tuple[str, ...] = ()
    kept: Tuple[str, ...] = ()
    """Automatic variables a rule confirmed under the name they already had."""
    skips_truncated: bool = False
    """True when more than :data:`MAX_SKIPS` proposals were skipped: ``skipped`` then lists only the first ones."""

    @property
    def mapping(self) -> Dict[str, str]:
        """Old name to new name for every renamed variable."""
        return {rename.old: rename.new for rename in self.renames}

    def __len__(self) -> int:
        return len(self.renames)

    def apply(self, func: FuncModel, *, commit: bool = True) -> FuncModel:
        """``func`` with the renames applied.

        With ``commit`` the renamed (and the confirmed) variables become
        non-automatic, the way a rename in Binary Ninja turns a variable into a
        user variable.
        """
        mapping = self.mapping
        auto = {new: False for new in list(mapping.values()) + list(self.kept)} if commit else None
        return func.with_names(mapping, renamed=frozenset(), auto=auto)


def _describe_error(rule: str, exc: BaseException) -> str:
    text = f"{rule}: {type(exc).__name__}: {exc}"
    return text if len(text) <= MAX_ERROR_LENGTH else text[: MAX_ERROR_LENGTH - 3] + "..."


class RenameEngine:
    """Runs ``rules`` (in order, which is also their priority) on function models."""

    def __init__(self, rules: Sequence[object], *, max_passes: int = MAX_PASSES) -> None:
        if isinstance(max_passes, bool) or not isinstance(max_passes, int) or not 1 <= max_passes <= MAX_PASSES:
            raise ValueError(f"max_passes must be an int from 1 to {MAX_PASSES}")
        rules = list(rules)
        for rule in rules:
            name = getattr(rule, "name", None)
            if not isinstance(name, str) or not name or not callable(getattr(rule, "apply", None)):
                raise TypeError("every rule needs a non-empty str 'name' and an 'apply' method")
        self._rules: Tuple[object, ...] = tuple(rules)
        self.max_passes = max_passes

    @property
    def rules(self) -> Tuple[object, ...]:
        return self._rules

    def run(self, func: FuncModel, *, should_stop: Optional[Callable[[], bool]] = None) -> RenameResult:
        """The renames for ``func``.

        ``should_stop`` is polled before every rule; once it returns True the run
        ends early with a partial, non-converged result.
        """
        if not isinstance(func, FuncModel):
            raise TypeError("RenameEngine.run expects a FuncModel")
        rules = [rule for rule in self._rules if bool(getattr(rule, "enabled", True))]
        return _Run(func, rules, self.max_passes, should_stop).run()


class _Run:
    """State of one engine run.  Variables are identified by their name in the input model."""

    def __init__(self, func: FuncModel, rules: List[object], max_passes: int,
                 should_stop: Optional[Callable[[], bool]] = None) -> None:
        self.base = func.normalized()
        self.rules = rules
        self.max_passes = max_passes
        self.should_stop = should_stop
        self.arch = func.arch
        table = self.base.table()
        self.order: List[str] = list(table)
        self.auto: Dict[str, bool] = {name: var.is_auto for name, var in table.items()}
        self.current: Dict[str, str] = {name: name for name in self.order}
        self.owner: Dict[str, str] = {name: name for name in self.order}
        self.history: Dict[str, List[str]] = {}
        self.evidence: Dict[str, List[str]] = {}
        self.reserved: Set[str] = {call.target for call in self.base.calls() if call.target}
        for node in self.base.walk():
            if isinstance(node, GlobalRef):
                self.reserved.add(node.name)
                self.reserved.add(strip_decorations(node.name))
        if func.name:
            self.reserved.add(func.name)
        self.reserved.difference_update(self.order)
        self.skips: List[Skip] = []
        self.skip_keys: Set[Tuple[str, str, str, str]] = set()
        self.skips_truncated = False
        self.errors: List[str] = []
        self.view: Optional[FuncModel] = None
        self.pending: List[Tuple[str, str, str]] = []  # held-back fallbacks: (rule, original variable, name)
        # Suffix bookkeeping, so that a search for a free "<stem>_<n>" need not start at 2 every time:
        # every "<stem>_<j>" with 2 <= j < _hint[stem] is taken (by a variable or a reserved name) and does
        # not look generated, and _passed[name] lists (stem, j) for each such candidate called name.
        self._hint: Dict[str, int] = {}
        self._passed: Dict[str, List[Tuple[str, int]]] = {}

    # ---------------------------------------------------------- helpers

    def _skip(self, rule: str, var: str, wanted: str, reason: str) -> None:
        key = (rule, var, wanted, reason)
        if key in self.skip_keys:
            return
        if len(self.skips) >= MAX_SKIPS:
            self.skips_truncated = True
            return
        self.skip_keys.add(key)
        self.skips.append(Skip(rule, var, wanted[:NAME_MAX_LENGTH * 2], reason))

    def _view(self) -> FuncModel:
        if self.view is None:
            renamed = {self.current[name] for name in self.history}
            self.view = self.base.with_names(self.current, renamed=renamed)
        return self.view

    def _is_placeholder(self, name: str) -> bool:
        return is_auto_name(name, self.arch)

    def _unique(self, name: str, var: str, taken: Callable[[str], bool]) -> Optional[str]:
        """``name`` or its first free suffixed form for the variable currently named ``var``.

        The result is the one :func:`~.naming.unique_name` gives (searching from
        ``_2`` with at most as many tries as there are variables and reserved
        names), but the suffixes known to be taken are skipped, so that many
        variables proposed the same name cost linear, not quadratic, time.
        """
        if not taken(name):
            return name
        stem = name.rstrip("_") or name
        start = self._hint.get(stem, 2)
        # every candidate below start is taken by someone else, unless it is var's own name: then the
        # search from _2 would have stopped there
        if any(passed_stem == stem and number < start for passed_stem, number in self._passed.get(var, ())):
            return var
        limit = len(self.owner) + len(self.reserved) + 1
        found: Optional[str] = None
        number = start
        while number < limit + 2:
            candidate = _suffixed(stem, number)
            if self._is_placeholder(candidate):
                break  # the suffixed names would look generated
            if not taken(candidate):
                found = candidate
                break
            number += 1
        for skipped in range(start, number):
            entries = self._passed.setdefault(_suffixed(stem, skipped), [])
            if (stem, skipped) not in entries:
                entries.append((stem, skipped))
        self._hint[stem] = number
        return found

    def _release(self, name: str) -> None:
        """``name`` is no longer a variable's name: searches must consider its suffixes again."""
        for stem, number in self._passed.pop(name, ()):
            self._hint[stem] = min(self._hint.get(stem, 2), number)

    def _claim(self, original: str, rule: str, wanted: str) -> bool:
        """A proposal kept the current name: the variable counts as named from now on."""
        if original in self.history:
            return False
        self._record(original, rule, wanted)
        return True

    def _record(self, original: str, rule: str, wanted: str) -> None:
        self.history.setdefault(original, []).append(rule)
        evidence = getattr(wanted, "evidence", "")
        self.evidence.setdefault(original, []).append(str(evidence)[:MAX_EVIDENCE] if isinstance(evidence, str) else "")
        self.view = None

    def _rename(self, rule: str, var: str, wanted: str) -> bool:
        """Apply one proposal for the variable currently named ``var``; True if the names changed."""
        original = self.owner.get(var)
        if original is None:
            self._skip(rule, var, wanted, SKIP_UNKNOWN)
            return False
        if not self.auto[original]:
            self._skip(rule, var, wanted, SKIP_NOT_AUTO)
            return False
        name = sanitize_name(wanted)
        if not name:
            self._skip(rule, var, wanted, SKIP_INVALID)
            return False
        if self._is_placeholder(name):
            self._skip(rule, var, wanted, SKIP_PLACEHOLDER)
            return False
        if name == var:
            return self._claim(original, rule, wanted)

        def taken(candidate: str) -> bool:
            if candidate == var:
                return False
            return candidate in self.owner or candidate in self.reserved

        final = self._unique(name, var, taken)
        if final is None:
            self._skip(rule, var, wanted, SKIP_NO_UNIQUE)
            return False
        if final == var:
            return self._claim(original, rule, wanted)
        del self.owner[var]
        self._release(var)
        self.owner[final] = original
        self.current[original] = final
        self._record(original, rule, wanted)
        return True

    def _apply_rule(self, rule: object) -> bool:
        rule_name = str(getattr(rule, "name", "rule"))
        try:
            proposals = rule.apply(self._view())  # type: ignore[attr-defined]
        except Exception as exc:  # a broken rule must not stop the others
            self.errors.append(_describe_error(rule_name, exc))
            return False
        if not isinstance(proposals, Mapping):
            self.errors.append(f"{rule_name}: returned {type(proposals).__name__}, not a mapping")
            return False
        changed = False
        try:
            items = list(itertools.islice(proposals.items(), max(1, len(self.order))))
        except Exception as exc:
            self.errors.append(_describe_error(rule_name, exc))
            return False
        for var, wanted in items:
            if not isinstance(var, str) or not isinstance(wanted, str):
                self._skip(rule_name, repr(var)[:80], repr(wanted)[:80], SKIP_BAD_TYPE)
                continue
            if getattr(wanted, "fallback", False) is True:
                original = self.owner.get(var)
                if original is not None and self.auto[original] and original not in self.history:
                    self.pending.append((rule_name, original, wanted))
                    continue
            if self._rename(rule_name, var, wanted):
                changed = True
        return changed

    def _apply_fallbacks(self) -> bool:
        """Apply the held-back fallback proposals for variables no rule named."""
        changed = False
        pending, self.pending = self.pending, []
        for rule_name, original, wanted in pending:
            if original in self.history:
                continue  # another rule named it: the fallback is not needed
            if self._rename(rule_name, self.current[original], wanted):
                changed = True
        return changed

    # ------------------------------------------------------------- run

    def run(self) -> RenameResult:
        passes = 0
        converged = False
        if any(self.auto.values()) and self.rules:
            stopped = False
            while passes < self.max_passes:
                passes += 1
                changed = False
                for rule in self.rules:
                    if self.should_stop is not None and self.should_stop():
                        stopped = True
                        break
                    if self._apply_rule(rule):
                        changed = True
                if stopped:
                    break
                if changed and passes < self.max_passes:
                    # the new names may lead a rule to a better name in the next pass, where the
                    # rules propose their fallbacks again: hold them back until a pass is quiet
                    self.pending = []
                elif self._apply_fallbacks():
                    changed = True
                if not changed:
                    converged = True
                    break
        else:
            converged = True
        renames = tuple(
            Rename(name, self.current[name], tuple(self.history[name]), tuple(self.evidence[name]))
            for name in self.order
            if self.current[name] != name
        )
        return RenameResult(
            function=self.base.name,
            renames=renames,
            passes=passes,
            converged=converged,
            skipped=tuple(self.skips),
            errors=tuple(self.errors),
            kept=tuple(name for name in self.order if name in self.history and self.current[name] == name),
            skips_truncated=self.skips_truncated,
        )


def check_result(func: FuncModel, result: RenameResult) -> None:
    """Raise :class:`ModelError` unless ``result`` satisfies the engine's guarantees for ``func``."""
    table = func.table()
    seen: Dict[str, str] = {}
    mapping = result.mapping
    for old, var in table.items():
        new = mapping.get(old, old)
        if new in seen:
            raise ModelError(f"{old!r} and {seen[new]!r} share the name {new!r}")
        seen[new] = old
        if old in mapping:
            if not var.is_auto:
                raise ModelError(f"{old!r} is not automatic but was renamed")
            if sanitize_name(new) != new or len(new) > NAME_MAX_LENGTH:
                raise ModelError(f"{new!r} is not a sanitised name")
            if is_auto_name(new, func.arch):
                raise ModelError(f"{new!r} looks generated")
    for old in mapping:
        if old not in table:
            raise ModelError(f"{old!r} is not a variable of the function")
