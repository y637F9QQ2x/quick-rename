"""A small, inspectable stand-in for the Binary Ninja Python API.

Only the parts Quick Rename uses (plus the generic pieces every extension test
needs) are modelled.  Names, signatures and enum values follow the real API
(``binaryninja`` 5.x/6.x); every call that changes state is recorded so tests
can assert on it.  ``reset()`` restores the initial state.
"""

from __future__ import annotations

import contextlib
import copy
import enum
import json
import re
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple

FAKE = True
__version__ = "6.0.0-fake"

# --------------------------------------------------------------------- enums


class SymbolType(enum.IntEnum):
    FunctionSymbol = 0
    ImportAddressSymbol = 1
    ImportedFunctionSymbol = 2
    DataSymbol = 3
    ImportedDataSymbol = 4
    ExternalSymbol = 5
    LibraryFunctionSymbol = 6
    SymbolicFunctionSymbol = 7
    LocalLabelSymbol = 8


class HighlightStandardColor(enum.IntEnum):
    NoHighlightColor = 0
    BlueHighlightColor = 1
    GreenHighlightColor = 2
    CyanHighlightColor = 3
    RedHighlightColor = 4
    MagentaHighlightColor = 5
    YellowHighlightColor = 6
    OrangeHighlightColor = 7
    WhiteHighlightColor = 8
    BlackHighlightColor = 9


class TypeClass(enum.IntEnum):
    VoidTypeClass = 0
    BoolTypeClass = 1
    IntegerTypeClass = 2
    FloatTypeClass = 3
    StructureTypeClass = 4
    EnumerationTypeClass = 5
    PointerTypeClass = 6
    ArrayTypeClass = 7
    FunctionTypeClass = 8
    VarArgsTypeClass = 9
    ValueTypeClass = 10
    NamedTypeReferenceClass = 11
    WideCharTypeClass = 12
    FragmentTypeClass = 13


class VariableSourceType(enum.IntEnum):
    StackVariableSourceType = 0
    RegisterVariableSourceType = 1
    FlagVariableSourceType = 2
    CompositeReturnValueSourceType = 3
    CompositeParameterSourceType = 4


class StringType(enum.IntEnum):
    AsciiString = 0
    Utf16String = 1
    Utf32String = 2
    Utf8String = 3


class LogLevel(enum.IntEnum):
    DebugLog = 0
    InfoLog = 1
    WarningLog = 2
    ErrorLog = 3
    AlertLog = 4


class MessageBoxButtonSet(enum.IntEnum):
    OKButtonSet = 0
    YesNoButtonSet = 1
    YesNoCancelButtonSet = 2


class MessageBoxIcon(enum.IntEnum):
    InformationIcon = 0
    QuestionIcon = 1
    WarningIcon = 2
    ErrorIcon = 3


class MessageBoxButtonResult(enum.IntEnum):
    NoButton = 0
    YesButton = 1
    OKButton = 2
    CancelButton = 3


class SettingsScope(enum.IntFlag):
    SettingsInvalidScope = 0
    SettingsAutoScope = 1
    SettingsDefaultScope = 2
    SettingsUserScope = 4
    SettingsProjectScope = 8
    SettingsResourceScope = 16


class BuiltinType(enum.IntEnum):
    BuiltinNone = 0
    BuiltinMemcpy = 1
    BuiltinMemset = 2
    BuiltinStrncpy = 3
    BuiltinStrcpy = 4
    BuiltinWcscpy = 5
    BuiltinWmemcpy = 6


class AnalysisSkipReason(enum.IntEnum):
    NoSkipReason = 0
    AlwaysSkipReason = 1
    ExceedFunctionSizeSkipReason = 2
    ExceedFunctionAnalysisTimeSkipReason = 3
    ExceedFunctionUpdateCountSkipReason = 4
    NewAutoFunctionAnalysisSuppressedReason = 5
    BasicAnalysisSkipReason = 6
    IntermediateAnalysisSkipReason = 7
    AnalysisPipelineSuspendedReason = 8


_HLIL_NAMES = """
HLIL_NOP HLIL_BLOCK HLIL_IF HLIL_WHILE HLIL_DO_WHILE HLIL_FOR HLIL_SWITCH HLIL_CASE HLIL_BREAK
HLIL_CONTINUE HLIL_JUMP HLIL_RET HLIL_NORET HLIL_GOTO HLIL_LABEL HLIL_VAR_DECLARE HLIL_VAR_INIT
HLIL_ASSIGN HLIL_ASSIGN_UNPACK HLIL_FORCE_VER HLIL_ASSERT HLIL_VAR HLIL_STRUCT_FIELD HLIL_ARRAY_INDEX
HLIL_SPLIT HLIL_DEREF HLIL_DEREF_FIELD HLIL_ADDRESS_OF HLIL_PASS_BY_REF HLIL_RETURN_BY_REF HLIL_CONST
HLIL_CONST_DATA HLIL_CONST_PTR HLIL_EXTERN_PTR HLIL_FLOAT_CONST HLIL_IMPORT HLIL_ADD HLIL_ADC HLIL_SUB
HLIL_SBB HLIL_AND HLIL_OR HLIL_XOR HLIL_LSL HLIL_LSR HLIL_ASR HLIL_ROL HLIL_RLC HLIL_ROR HLIL_RRC
HLIL_MUL HLIL_MULU_DP HLIL_MULS_DP HLIL_DIVU HLIL_DIVU_DP HLIL_DIVS HLIL_DIVS_DP HLIL_MODU
HLIL_MODU_DP HLIL_MODS HLIL_MODS_DP HLIL_NEG HLIL_NOT HLIL_SX HLIL_ZX HLIL_LOW_PART HLIL_CALL
HLIL_CMP_E HLIL_CMP_NE HLIL_CMP_SLT HLIL_CMP_ULT HLIL_CMP_SLE HLIL_CMP_ULE HLIL_CMP_SGE HLIL_CMP_UGE
HLIL_CMP_SGT HLIL_CMP_UGT HLIL_TEST_BIT HLIL_BOOL_TO_INT HLIL_ADD_OVERFLOW HLIL_SYSCALL HLIL_TAILCALL
HLIL_INTRINSIC HLIL_BP HLIL_TRAP HLIL_UNDEF HLIL_UNIMPL HLIL_UNIMPL_MEM HLIL_STRUCT_INIT
HLIL_STRUCT_INIT_FIELD HLIL_FADD HLIL_FSUB HLIL_FMUL HLIL_FDIV HLIL_FSQRT HLIL_FNEG HLIL_FABS
HLIL_FLOAT_TO_INT HLIL_INT_TO_FLOAT HLIL_FLOAT_CONV HLIL_ROUND_TO_INT HLIL_FLOOR HLIL_CEIL HLIL_FTRUNC
HLIL_FCMP_E HLIL_FCMP_NE HLIL_FCMP_LT HLIL_FCMP_LE HLIL_FCMP_GE HLIL_FCMP_GT HLIL_FCMP_O HLIL_FCMP_UO
HLIL_UNREACHABLE HLIL_WHILE_SSA HLIL_DO_WHILE_SSA HLIL_FOR_SSA HLIL_VAR_INIT_SSA HLIL_ASSIGN_MEM_SSA
HLIL_ASSIGN_UNPACK_MEM_SSA HLIL_FORCE_VER_SSA HLIL_ASSERT_SSA HLIL_VAR_SSA HLIL_VAR_SSA_PARTIAL
HLIL_ARRAY_INDEX_SSA HLIL_DEREF_SSA HLIL_DEREF_FIELD_SSA HLIL_CALL_SSA HLIL_SYSCALL_SSA
HLIL_INTRINSIC_SSA HLIL_VAR_PHI HLIL_MEM_PHI HLIL_BSWAP HLIL_POPCNT HLIL_CLZ HLIL_CTZ HLIL_RBIT
HLIL_CLS HLIL_MINS HLIL_MAXS HLIL_MINU HLIL_MAXU HLIL_ABS
""".split()

HighLevelILOperation = enum.IntEnum(  # type: ignore[misc]
    "HighLevelILOperation", [(name, index) for index, name in enumerate(_HLIL_NAMES)]
)

# ------------------------------------------------------------------- logging

log_messages: List[Tuple[str, str, str]] = []
"""(level, logger name, text) for every log call."""


def _log(level: str, text: Any, logger: str = "") -> None:
    log_messages.append((level, str(logger), str(text)))


def log_debug(text: Any, logger: str = "") -> None:
    _log("debug", text, logger)


def log_info(text: Any, logger: str = "") -> None:
    _log("info", text, logger)


def log_warn(text: Any, logger: str = "") -> None:
    _log("warn", text, logger)


def log_error(text: Any, logger: str = "") -> None:
    _log("error", text, logger)


def log_alert(text: Any, logger: str = "") -> None:
    _log("alert", text, logger)


def logged(level: Optional[str] = None) -> List[str]:
    """Texts logged at ``level`` (all levels when None)."""
    return [text for lvl, _, text in log_messages if level is None or lvl == level]


# ------------------------------------------------------------- UI and prompts

_state: Dict[str, Any] = {"ui": False}
_answers: Dict[str, List[Any]] = {}
interaction_calls: List[Tuple[str, Tuple[Any, ...]]] = []
reports: List[Dict[str, Any]] = []
message_boxes: List[Dict[str, Any]] = []


def core_ui_enabled() -> bool:
    return bool(_state["ui"])


def set_ui_enabled(value: bool) -> None:
    _state["ui"] = bool(value)


def execute_on_main_thread(func: Callable[[], Any]) -> None:
    func()


def execute_on_main_thread_and_wait(func: Callable[[], Any]) -> None:
    func()


def is_main_thread() -> bool:
    return True


def queue_answers(function_name: str, *values: Any) -> None:
    """Script the next return values of an interaction function."""
    _answers.setdefault(function_name, []).extend(values)


def _answer(function_name: str, default: Any = None) -> Any:
    queue = _answers.get(function_name)
    if queue:
        return queue.pop(0)
    return default


def show_message_box(
    title: str,
    text: str,
    buttons: MessageBoxButtonSet = MessageBoxButtonSet.OKButtonSet,
    icon: MessageBoxIcon = MessageBoxIcon.InformationIcon,
) -> MessageBoxButtonResult:
    message_boxes.append({"title": title, "text": text, "buttons": buttons, "icon": icon})
    default = MessageBoxButtonResult.OKButton if buttons == MessageBoxButtonSet.OKButtonSet else MessageBoxButtonResult.NoButton
    return _answer("show_message_box", default)


def show_markdown_report(title: str, contents: str, plaintext: str = "") -> None:
    reports.append({"kind": "markdown", "title": title, "contents": contents, "plaintext": plaintext})


def show_plain_text_report(title: str, contents: str) -> None:
    reports.append({"kind": "text", "title": title, "contents": contents, "plaintext": contents})


def get_text_line_input(prompt: str, title: str) -> Optional[bytes]:
    interaction_calls.append(("get_text_line_input", (prompt, title)))
    value = _answer("get_text_line_input")
    return value.encode("utf-8") if isinstance(value, str) else value


def get_choice_input(prompt: str, title: str, choices: Sequence[str]) -> Optional[int]:
    for choice in choices:
        str(choice).encode("charmap")
    interaction_calls.append(("get_choice_input", (prompt, title, list(choices))))
    return _answer("get_choice_input")


def get_open_filename_input(prompt: str, ext: str = "") -> Optional[str]:
    interaction_calls.append(("get_open_filename_input", (prompt, ext)))
    return _answer("get_open_filename_input")


def get_save_filename_input(prompt: str, ext: str = "", default_name: str = "") -> Optional[str]:
    interaction_calls.append(("get_save_filename_input", (prompt, ext, default_name)))
    return _answer("get_save_filename_input")


class LabelField:
    def __init__(self, text: str) -> None:
        self.text = text


class SeparatorField:
    pass


class CheckboxField:
    """Like the real field: ``result`` is None until the form was submitted."""

    def __init__(self, prompt: str, default: Optional[bool]) -> None:
        self.prompt = prompt
        self.default = default
        self.result: Optional[bool] = None


def get_form_input(fields: Sequence[Any], title: str) -> bool:
    """Scripted with ``queue_answers("get_form_input", answer)``: False cancels, True submits the
    defaults, a list of booleans sets the checkboxes in order (missing ones keep their default)."""
    for item in fields:
        if isinstance(item, (CheckboxField, LabelField)):
            text = item.prompt if isinstance(item, CheckboxField) else item.text
            str(text).encode("utf-8")
    interaction_calls.append(("get_form_input", (list(fields), title)))
    answer = _answer("get_form_input", True)
    if answer is False or answer is None:
        return False
    boxes = [item for item in fields if isinstance(item, CheckboxField)]
    values = list(answer) if isinstance(answer, (list, tuple)) else []
    for index, box in enumerate(boxes):
        box.result = bool(values[index]) if index < len(values) else bool(box.default)
    return True


# ------------------------------------------------------------- PluginCommand


class PluginCommand:
    """Records registrations in ``PluginCommand.registered``."""

    registered: List["PluginCommand"] = []

    def __init__(self, kind: str, name: str, description: str, action: Callable[..., Any], is_valid: Any) -> None:
        self.kind = kind
        self.name = name
        self.description = description
        self.action = action
        self.is_valid = is_valid

    @classmethod
    def _record(cls, kind: str, name: str, description: str, action: Any, is_valid: Any) -> None:
        if not isinstance(name, str) or not name:
            raise TypeError("name must be a non-empty str")
        if not isinstance(description, str):
            raise TypeError("description must be a str")
        if not callable(action):
            raise TypeError("action must be callable")
        if is_valid is not None and not callable(is_valid):
            raise TypeError("is_valid must be callable or None")
        cls.registered.append(cls(kind, name, description, action, is_valid))

    @classmethod
    def register(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("global", name, description, action, is_valid)

    @classmethod
    def register_for_address(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("address", name, description, action, is_valid)

    @classmethod
    def register_for_range(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("range", name, description, action, is_valid)

    @classmethod
    def register_for_function(cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None) -> None:
        cls._record("function", name, description, action, is_valid)

    @classmethod
    def register_for_high_level_il_function(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("hlil_function", name, description, action, is_valid)

    @classmethod
    def register_for_high_level_il_instruction(
        cls, name: str, description: str, action: Callable[..., Any], is_valid: Any = None
    ) -> None:
        cls._record("hlil_instruction", name, description, action, is_valid)

    @classmethod
    def find(cls, name: str) -> "PluginCommand":
        for command in cls.registered:
            if command.name == name:
                return command
        raise KeyError(name)

    @classmethod
    def names(cls) -> List[str]:
        return [command.name for command in cls.registered]

    @classmethod
    def reset(cls) -> None:
        cls.registered.clear()


# ------------------------------------------------------------------ Settings


class Settings:
    """Dict-backed settings shared by every instance (like the default schema)."""

    groups: Dict[str, str] = {}
    schema: Dict[str, Dict[str, Any]] = {}
    values: Dict[str, Any] = {}
    rejected: List[str] = []
    _types = {"array", "boolean", "number", "string", "object"}

    def __init__(self, instance_id: Optional[str] = None) -> None:
        self.instance_id = instance_id or "default"

    def register_group(self, group: str, title: str) -> bool:
        if not isinstance(group, str) or not group or not isinstance(title, str):
            return False
        Settings.groups[group] = title
        return True

    def register_setting(self, key: str, properties: str) -> bool:
        ok = self._valid(key, properties)
        if not ok:
            Settings.rejected.append(key)
            return False
        Settings.schema[key] = json.loads(properties)
        return True

    def _valid(self, key: Any, properties: Any) -> bool:
        if not isinstance(key, str) or "." not in key or key in Settings.schema:
            return False
        if key.split(".", 1)[0] not in Settings.groups:
            return False
        try:
            parsed = json.loads(properties)
        except (TypeError, ValueError):
            return False
        if not isinstance(parsed, dict):
            return False
        if not all(isinstance(parsed.get(name), str) for name in ("title", "type", "description")):
            return False
        if parsed["type"] not in self._types or "default" not in parsed:
            return False
        expected = {"boolean": bool, "number": (int, float), "string": str, "array": list, "object": dict}[parsed["type"]]
        default = parsed["default"]
        if not isinstance(default, expected) or (parsed["type"] == "number" and isinstance(default, bool)):
            return False
        return True

    def contains(self, key: str) -> bool:
        return key in Settings.schema

    def _get(self, key: str, fallback: Any) -> Any:
        if key in Settings.values:
            return Settings.values[key]
        if key in Settings.schema:
            return Settings.schema[key].get("default", fallback)
        return fallback

    def get_bool(self, key: str, resource: Any = None) -> bool:
        return bool(self._get(key, False))

    def get_integer(self, key: str, resource: Any = None) -> int:
        return int(self._get(key, 0))

    def get_double(self, key: str, resource: Any = None) -> float:
        return float(self._get(key, 0.0))

    def get_string(self, key: str, resource: Any = None) -> str:
        return str(self._get(key, ""))

    def get_string_list(self, key: str, resource: Any = None) -> List[str]:
        return list(self._get(key, []))

    scopes: Dict[str, Any] = {}

    def _set(self, key: str, value: Any, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        if key not in Settings.schema:
            return False
        Settings.values[key] = value
        Settings.scopes[key] = scope
        return True

    def set_bool(self, key: str, value: bool, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, bool(value), scope)

    def set_integer(self, key: str, value: int, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, int(value))

    def set_double(self, key: str, value: float, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, float(value))

    def set_string(self, key: str, value: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, str(value), scope)

    def set_string_list(self, key: str, value: List[str], resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return self._set(key, list(value))

    def reset(self, key: str, resource: Any = None, scope: Any = SettingsScope.SettingsAutoScope) -> bool:
        return Settings.values.pop(key, None) is not None

    @classmethod
    def reset_all_state(cls) -> None:
        cls.groups.clear()
        cls.schema.clear()
        cls.values.clear()
        cls.rejected.clear()
        cls.scopes.clear()


# ----------------------------------------------------------- background tasks


class BackgroundTask:
    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        self._progress = initial_progress_text
        self.progress_history = [initial_progress_text]
        self.can_cancel = can_cancel
        self._cancelled = False
        self.finished = False

    @property
    def progress(self) -> str:
        return self._progress

    @progress.setter
    def progress(self, value: str) -> None:
        self._progress = str(value)
        self.progress_history.append(self._progress)
        limit = BackgroundTaskThread.cancel_after_updates
        if limit is not None and len(self.progress_history) - 1 >= limit:
            self._cancelled = True

    @property
    def cancelled(self) -> bool:
        return self._cancelled

    @cancelled.setter
    def cancelled(self, value: bool) -> None:
        if value:
            self._cancelled = True

    def cancel(self) -> None:
        self._cancelled = True

    def finish(self) -> None:
        self.finished = True


class BackgroundTaskThread(BackgroundTask):
    """``start()`` runs ``run()`` synchronously so tests stay deterministic."""

    started: List["BackgroundTaskThread"] = []
    cancel_after_updates: Optional[int] = None
    """Test hook: mark tasks cancelled after this many progress updates."""

    def __init__(self, initial_progress_text: str = "", can_cancel: bool = False) -> None:
        BackgroundTask.__init__(self, initial_progress_text, can_cancel)

    def run(self) -> None:
        pass

    def start(self) -> None:
        BackgroundTaskThread.started.append(self)
        try:
            self.run()
        finally:
            self.finish()

    def join(self, timeout: Optional[float] = None) -> None:
        pass


# --------------------------------------------------------------------- types


class BoolWithConfidence:
    def __init__(self, value: bool, confidence: int = 255) -> None:
        self.value = value
        self.confidence = confidence

    def __bool__(self) -> bool:
        return bool(self.value)


class StructureMember:
    def __init__(self, type: "Type", name: str, offset: int) -> None:  # noqa: A002 - real API name
        self.type = type
        self.name = name
        self.offset = offset


class FunctionParameter:
    def __init__(self, type: "Type", name: str = "") -> None:  # noqa: A002 - real API name
        self.type = type
        self.name = name


class Type:
    """A type with just enough structure for Quick Rename (text, class, target, members, parameters)."""

    def __init__(
        self,
        type_class: TypeClass,
        text: str,
        *,
        target: Optional["Type"] = None,
        members: Sequence[StructureMember] = (),
        parameters: Sequence[FunctionParameter] = (),
        return_value: Optional["Type"] = None,
        variadic: bool = False,
        name: Optional[str] = None,
        after: str = "",
    ) -> None:
        self._type_class = type_class
        self._text = text
        self._target = target
        self._members = list(members)
        self._parameters = list(parameters)
        self._return_value = return_value
        self._variadic = variadic
        self._name = name
        self._after = after

    # constructors ---------------------------------------------------------

    @classmethod
    def int(cls, width: int = 4, sign: bool = True, alternate_name: str = "") -> "Type":
        text = alternate_name or f"{'' if sign else 'u'}int{width * 8}_t"
        return cls(TypeClass.IntegerTypeClass, text)

    @classmethod
    def char(cls) -> "Type":
        return cls(TypeClass.IntegerTypeClass, "char")

    @classmethod
    def void(cls) -> "Type":
        return cls(TypeClass.VoidTypeClass, "void")

    @classmethod
    def pointer(cls, target: "Type", const: bool = False) -> "Type":
        text = f"{target} const*" if const else f"{target}*"
        return cls(TypeClass.PointerTypeClass, text, target=target)

    @classmethod
    def array(cls, element: "Type", count: int) -> "Type":
        return cls(TypeClass.ArrayTypeClass, f"{element}", target=element, after=f"[{count:#x}]")

    @classmethod
    def structure(cls, name: str, members: Sequence[Tuple[str, "Type", int]]) -> "Type":
        return cls(
            TypeClass.StructureTypeClass,
            f"struct {name}",
            members=[StructureMember(type_, member, offset) for member, type_, offset in members],
        )

    @classmethod
    def named_type_reference(cls, name: str) -> "Type":
        return cls(TypeClass.NamedTypeReferenceClass, name, name=name)

    @classmethod
    def function(
        cls, ret: "Type", params: Sequence[Tuple["Type", str]] = (), variable_arguments: bool = False
    ) -> "Type":
        parameters = [FunctionParameter(type_, name) for type_, name in params]
        inner = ", ".join(f"{type_} {name}".strip() for type_, name in params)
        return cls(
            TypeClass.FunctionTypeClass,
            f"{ret} ({inner})",
            parameters=parameters,
            return_value=ret,
            variadic=variable_arguments,
        )

    # API ------------------------------------------------------------------

    @property
    def type_class(self) -> TypeClass:
        return self._type_class

    @property
    def target(self) -> "Type":
        if self._target is None:
            raise AttributeError("type has no target")
        return self._target

    @property
    def element_type(self) -> "Type":
        return self.target

    @property
    def members(self) -> List[StructureMember]:
        if self._type_class != TypeClass.StructureTypeClass:
            raise AttributeError("not a structure")
        return list(self._members)

    def member_at_offset(self, offset: int) -> StructureMember:
        for member in self.members:
            if member.offset == offset:
                return member
        raise ValueError(f"No member exists at offset {offset}")

    @property
    def parameters(self) -> List[FunctionParameter]:
        if self._type_class != TypeClass.FunctionTypeClass:
            raise AttributeError("not a function type")
        return list(self._parameters)

    @property
    def return_value(self) -> "Type":
        if self._return_value is None:
            raise AttributeError("not a function type")
        return self._return_value

    @property
    def has_variable_arguments(self) -> BoolWithConfidence:
        return BoolWithConfidence(self._variadic)

    @property
    def name(self) -> Optional[str]:
        return self._name

    def deref_named_type_reference(self, view: "BinaryView") -> "Type":
        if self._type_class != TypeClass.NamedTypeReferenceClass:
            return self
        seen = set()
        current: Type = self
        while current._type_class == TypeClass.NamedTypeReferenceClass and current._name not in seen:
            seen.add(current._name)
            resolved = view.types.get(current._name or "")
            if resolved is None:
                return current
            current = resolved
        return current

    def get_string_before_name(self) -> str:
        return self._text

    def get_string_after_name(self) -> str:
        return self._after

    def immutable_copy(self) -> "Type":
        return self

    def __str__(self) -> str:
        return self._text + self._after

    def __repr__(self) -> str:
        return f"<type: {self}>"


# ------------------------------------------------------------ symbols, arch


class Symbol:
    def __init__(
        self,
        type: SymbolType,  # noqa: A002 - real API name
        addr: int,
        short_name: str,
        full_name: Optional[str] = None,
        raw_name: Optional[str] = None,
    ) -> None:
        self.type = SymbolType(type)
        self.address = addr
        self.short_name = short_name
        self.full_name = full_name or short_name
        self.raw_name = raw_name or short_name

    @property
    def name(self) -> str:
        return self.raw_name

    def __repr__(self) -> str:
        return f"<{self.type.name}: {self.full_name!r} @ {self.address:#x}>"


class RegisterInfo:
    def __init__(self, full_width_reg: str, size: int, offset: int = 0, index: Optional[int] = None) -> None:
        self.full_width_reg = full_width_reg
        self.size = size
        self.offset = offset
        self.index = index


class Architecture:
    """``registers`` maps register names to their full-width register (indexes follow the order)."""

    def __init__(self, name: str = "x86_64", address_size: int = 8, registers: Optional[Dict[str, str]] = None) -> None:
        self.name = name
        self.address_size = address_size
        self._reg_names = list(registers or {})
        self.regs: Dict[str, RegisterInfo] = {
            reg: RegisterInfo(full, address_size, 0, index) for index, (reg, full) in enumerate((registers or {}).items())
        }

    def get_reg_name(self, reg: int) -> str:
        if isinstance(reg, int) and 0 <= reg < len(self._reg_names):
            return self._reg_names[reg]
        return ""

    def get_reg_index(self, reg: str) -> int:
        return self._reg_names.index(reg)

    def __repr__(self) -> str:
        return f"<arch: {self.name}>"


class Platform:
    def __init__(self, name: str = "windows-x86_64", arch: Optional[Architecture] = None) -> None:
        self.name = name
        self.arch = arch or Architecture()


class FileMetadata:
    def __init__(self, filename: str = "") -> None:
        self.filename = filename
        self.original_filename = filename


class DataVariable:
    def __init__(self, view: "BinaryView", address: int, type: Type) -> None:  # noqa: A002 - real API name
        self.view = view
        self.address = address
        self.type = type

    @property
    def symbol(self) -> Optional[Symbol]:
        return self.view.get_symbol_at(self.address)

    @property
    def name(self) -> Optional[str]:
        symbol = self.symbol
        return None if symbol is None else symbol.name


# ----------------------------------------------------------------- variables


class Variable:
    """A function variable; ``name`` changes when the function creates a user variable for it."""

    def __init__(
        self,
        function: Optional["Function"],
        name: str,
        type: Optional[Type],  # noqa: A002 - real API name
        source_type: VariableSourceType = VariableSourceType.StackVariableSourceType,
        index: int = 0,
        storage: int = 0,
    ) -> None:
        self._function = function
        self._name = name
        self._type = type
        self._auto_name = name
        self._auto_type = type
        self.source_type = source_type
        self.index = index
        self.storage = storage

    @property
    def identifier(self) -> int:
        return (int(self.source_type) << 48) ^ ((self.index & 0xFFFF) << 32) ^ (self.storage & 0xFFFFFFFF)

    @property
    def name(self) -> str:
        return self._name

    @property
    def type(self) -> Optional[Type]:
        return self._type

    @property
    def function(self) -> Optional["Function"]:
        return self._function

    def _key(self) -> Tuple[int, int, int, int]:
        return (id(self._function), int(self.source_type), self.index, self.storage)

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Variable):
            return NotImplemented
        return self._key() == other._key()

    def __hash__(self) -> int:
        return hash(self._key())

    def __str__(self) -> str:
        return self._name

    def __repr__(self) -> str:
        return f"<var {self._type} {self._name}>"


# ---------------------------------------------------------------------- HLIL


class ConstantData:
    def __init__(self, data: bytes, builtin: BuiltinType = BuiltinType.BuiltinNone) -> None:
        self._data = bytes(data)
        self._builtin = builtin

    @property
    def data(self) -> bytes:
        return self._data

    @property
    def data_and_builtin(self) -> Tuple[bytes, BuiltinType]:
        return self._data, self._builtin


class StringRef:
    """Like the real StringRef: ``bytes()`` gives the raw bytes, ``str()`` the text."""

    def __init__(self, data: bytes) -> None:
        self._data = bytes(data)

    def __bytes__(self) -> bytes:
        return self._data

    def __str__(self) -> str:
        return self._data.decode("utf-8", "replace")

    def __len__(self) -> int:
        return len(self._data)


class DerivedString:
    def __init__(self, value: Any, location: Any = None, custom_type: Any = None) -> None:
        if isinstance(value, str):
            value = StringRef(value.encode("utf-8"))
        elif isinstance(value, (bytes, bytearray)):
            value = StringRef(bytes(value))
        self.value = value
        self.location = location
        self.custom_type = custom_type


class HighLevelILInstruction:
    """An HLIL expression; operand values are attributes, ``operands`` lists them in order.

    ``derived_string_reference`` and ``function`` can be passed like any field.
    """

    derived_string_reference: Optional[DerivedString] = None
    function: Optional["HighLevelILFunction"] = None

    _NOT_OPERANDS = frozenset({"derived_string_reference", "function"})

    def __init__(self, operation: Any, *, expr_type: Optional[Type] = None, address: int = 0, **fields: Any) -> None:
        if isinstance(operation, str):
            operation = HighLevelILOperation[operation]
        self.operation = operation
        self.expr_type = expr_type
        self.address = address
        self._fields = tuple(key for key in fields if key not in self._NOT_OPERANDS)
        for key, value in fields.items():
            setattr(self, key, value)

    @property
    def operands(self) -> List[Any]:
        return [getattr(self, key) for key in self._fields]

    def __repr__(self) -> str:
        return f"<{self.operation.name} {', '.join(f'{k}={getattr(self, k)!r}' for k in self._fields)}>"


class HLIL:
    """Builders for fake HLIL trees."""

    @staticmethod
    def op(name: str, expr_type: Optional[Type] = None, **fields: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction(name, expr_type=expr_type, **fields)

    @staticmethod
    def var(variable: Variable) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_VAR", expr_type=variable.type, var=variable)

    @staticmethod
    def const(value: int) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_CONST", constant=value)

    @staticmethod
    def const_ptr(value: int, string: Optional[str] = None, kind: StringType = StringType.AsciiString) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_CONST_PTR", constant=value, string=None if string is None else (string, kind))

    @staticmethod
    def import_(value: int) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_IMPORT", constant=value)

    @staticmethod
    def extern_ptr(value: int, offset: int = 0) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_EXTERN_PTR", constant=value, offset=offset)

    @staticmethod
    def const_data(data: bytes, builtin: BuiltinType = BuiltinType.BuiltinNone) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_CONST_DATA", constant_data=ConstantData(data, builtin))

    @staticmethod
    def derived(instr: HighLevelILInstruction, value: Any) -> HighLevelILInstruction:
        """``instr`` with a derived string reference (as Binary Ninja's string recognizers attach)."""
        instr.derived_string_reference = DerivedString(value)
        return instr

    @staticmethod
    def float_const(value: float) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_FLOAT_CONST", constant=value)

    @staticmethod
    def call(dest: HighLevelILInstruction, *params: HighLevelILInstruction) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_CALL", dest=dest, params=list(params))

    @staticmethod
    def tailcall(dest: HighLevelILInstruction, *params: HighLevelILInstruction) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_TAILCALL", dest=dest, params=list(params))

    @staticmethod
    def syscall(*params: HighLevelILInstruction) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_SYSCALL", params=list(params))

    @staticmethod
    def intrinsic(name: str, *params: HighLevelILInstruction) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_INTRINSIC", intrinsic=name, params=list(params))

    @staticmethod
    def var_init(variable: Variable, src: HighLevelILInstruction) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_VAR_INIT", dest=variable, src=src)

    @staticmethod
    def var_declare(variable: Variable) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_VAR_DECLARE", var=variable)

    @staticmethod
    def assign(dest: HighLevelILInstruction, src: HighLevelILInstruction) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_ASSIGN", dest=dest, src=src)

    @staticmethod
    def assign_unpack(dests: Sequence[HighLevelILInstruction], src: HighLevelILInstruction) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_ASSIGN_UNPACK", dest=list(dests), src=src)

    @staticmethod
    def block(*body: HighLevelILInstruction) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_BLOCK", body=list(body))

    @staticmethod
    def if_(condition: Any, true: Any, false: Any = None) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_IF", condition=condition, true=true, false=false or HLIL.nop())

    @staticmethod
    def while_(condition: Any, body: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_WHILE", condition=condition, body=body)

    @staticmethod
    def do_while(body: Any, condition: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_DO_WHILE", body=body, condition=condition)

    @staticmethod
    def for_(init: Any, condition: Any, update: Any, body: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_FOR", init=init, condition=condition, update=update, body=body)

    @staticmethod
    def switch(condition: Any, cases: Sequence[Any], default: Any = None) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_SWITCH", condition=condition, default=default or HLIL.nop(), cases=list(cases))

    @staticmethod
    def case(values: Sequence[Any], body: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_CASE", values=list(values), body=body)

    @staticmethod
    def ret(*values: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_RET", src=list(values))

    @staticmethod
    def jump(dest: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_JUMP", dest=dest)

    @staticmethod
    def nop() -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_NOP")

    @staticmethod
    def simple(name: str) -> HighLevelILInstruction:
        return HighLevelILInstruction(name)

    @staticmethod
    def struct_field(src: Any, offset: int, member_index: Optional[int] = None) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_STRUCT_FIELD", src=src, offset=offset, member_index=member_index)

    @staticmethod
    def deref_field(src: Any, offset: int, member_index: Optional[int] = None) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_DEREF_FIELD", src=src, offset=offset, member_index=member_index)

    @staticmethod
    def unary(name: str, src: Any, expr_type: Optional[Type] = None) -> HighLevelILInstruction:
        return HighLevelILInstruction(name, expr_type=expr_type, src=src)

    @staticmethod
    def binary(name: str, left: Any, right: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction(name, left=left, right=right)

    @staticmethod
    def address_of(src: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_ADDRESS_OF", src=src)

    @staticmethod
    def deref(src: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_DEREF", src=src)

    @staticmethod
    def array_index(src: Any, index: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_ARRAY_INDEX", src=src, index=index)

    @staticmethod
    def split(high: Any, low: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_SPLIT", high=high, low=low)

    @staticmethod
    def struct_init(*fields: Any) -> HighLevelILInstruction:
        return HighLevelILInstruction("HLIL_STRUCT_INIT", fields=list(fields))


class HighLevelILFunction:
    def __init__(self, root: Optional[HighLevelILInstruction], source_function: "Function") -> None:
        self.root = root
        self.source_function = source_function


# ------------------------------------------------------------------ Function


class Function:
    """A function with variables, an optional HLIL tree and user-variable bookkeeping."""

    def __init__(
        self,
        view: "BinaryView",
        start: int,
        name: Optional[str] = None,
        *,
        arch: Optional[Architecture] = None,
        symbol: Optional[Symbol] = None,
        type: Optional[Type] = None,  # noqa: A002 - real API name
    ) -> None:
        self._view = view
        self.start = start
        self._arch = arch or view.arch
        self._symbol = symbol or Symbol(SymbolType.FunctionSymbol, start, name or f"sub_{start:x}")
        self._type = type or Type.function(Type.int(4))
        self._vars: List[Variable] = []
        self._params: List[Variable] = []
        self.root: Optional[HighLevelILInstruction] = None
        self.hlil_available = True
        self.hlil_error: Optional[BaseException] = None
        self.analysis_skipped = False
        self.user_vars: Dict[Variable, Tuple[Optional[Type], str]] = {}
        self.rejected_names: set = set()
        self.comments: Dict[int, str] = {}
        self.metadata: Dict[str, Any] = {}
        self.callee_starts: Optional[List[int]] = None
        self.reanalyzed = 0

    # variables -------------------------------------------------------------

    def add_var(
        self,
        name: str,
        type: Optional[Type] = None,  # noqa: A002 - real API name
        *,
        param: bool = False,
        source_type: VariableSourceType = VariableSourceType.StackVariableSourceType,
        listed: bool = True,
    ) -> Variable:
        storage = -8 * (len(self._vars) + 1)
        stack_name = re.match(r"(var|arg)_([0-9a-fA-F]+)(?:_[0-9]+)?\Z", name)
        if stack_name and source_type == VariableSourceType.StackVariableSourceType:
            # like the real core: var_18 lives at stack offset -0x18, arg_8 at +0x8
            offset = int(stack_name.group(2), 16)
            storage = -offset if stack_name.group(1) == "var" else offset
        variable = Variable(self, name, type if type is not None else Type.int(4), source_type, len(self._vars) + 1, storage)
        if listed:
            self._vars.append(variable)
        if param:
            self._params.append(variable)
        return variable

    @property
    def vars(self) -> List[Variable]:
        return list(self._vars)

    @property
    def parameter_vars(self) -> List[Variable]:
        return list(self._params)

    def create_user_var(self, var: Variable, var_type: Any, name: str, ignore_disjoint_uses: bool = False) -> None:
        if name in self.rejected_names:
            raise ValueError(f"name {name!r} rejected")
        type_copy = var_type.immutable_copy()  # the real API calls this too (and fails on None)
        self._view._journal.append(("rename", self, var, var._name, var._type, self.user_vars.get(var)))
        var._name = name
        var._type = type_copy
        self.user_vars[var] = (type_copy, name)
        self._view.renames.append((self.start, name))

    def delete_user_var(self, var: Variable) -> None:
        """Like the real API: the variable gets its automatic name and type back."""
        self._view._journal.append(("rename", self, var, var._name, var._type, self.user_vars.get(var)))
        self.user_vars.pop(var, None)
        var._name = var._auto_name
        var._type = var._auto_type

    def is_var_user_defined(self, var: Variable) -> bool:
        return var in self.user_vars

    def get_variable_by_name(self, name: str) -> Optional[Variable]:
        for variable in self._vars:
            if variable.name == name:
                return variable
        return None

    # HLIL ---------------------------------------------------------------------

    @property
    def hlil(self) -> Optional[HighLevelILFunction]:
        if self.hlil_error is not None:
            raise self.hlil_error
        if not self.hlil_available:
            return None
        return HighLevelILFunction(self.root, self)

    @property
    def high_level_il(self) -> Optional[HighLevelILFunction]:
        return self.hlil

    # metadata -------------------------------------------------------------------

    @property
    def view(self) -> "BinaryView":
        return self._view

    @property
    def arch(self) -> Architecture:
        return self._arch

    @property
    def symbol(self) -> Symbol:
        return self._symbol

    @property
    def name(self) -> str:
        return self._symbol.name

    @property
    def type(self) -> Type:
        return self._type

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.comments[addr] = comment

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:  # noqa: N803
        self.metadata[key] = copy.deepcopy(md)

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata:
            raise KeyError(key)
        return copy.deepcopy(self.metadata[key])

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    @property
    def callees(self) -> List["Function"]:
        """Functions called through constant addresses in the HLIL (or ``callee_starts`` when set)."""
        if self.callee_starts is not None:
            starts = list(self.callee_starts)
        else:
            starts = []
            stack: List[Any] = [self.root]
            while stack:
                item = stack.pop()
                if isinstance(item, (list, tuple)):
                    stack.extend(item)
                    continue
                if not isinstance(item, HighLevelILInstruction):
                    continue
                if item.operation.name in ("HLIL_CALL", "HLIL_TAILCALL"):
                    dest = getattr(item, "dest", None)
                    if isinstance(dest, HighLevelILInstruction) and isinstance(getattr(dest, "constant", None), int):
                        starts.append(dest.constant)
                stack.extend(item.operands)
        return [self._view._functions[start] for start in starts if start in self._view._functions]

    def reanalyze(self, update_type: Any = None) -> None:
        self.reanalyzed += 1

    def __repr__(self) -> str:
        return f"<func: {self._arch.name}@{self.start:#x}>"


# ---------------------------------------------------------------- BinaryView


class Segment:
    def __init__(self, start: int, length: int, data_offset: int = 0, data_length: Optional[int] = None,
                 readable: bool = True, writable: bool = False, executable: bool = False) -> None:
        self.start = start
        self.length = length
        self.end = start + length
        self.data_offset = data_offset
        self.data_length = length if data_length is None else data_length
        self.readable = readable
        self.writable = writable
        self.executable = executable


class Section:
    def __init__(self, name: str, start: int, length: int, semantics: str = "ReadOnlyDataSectionSemantics") -> None:
        self.name = name
        self.start = start
        self.length = length
        self.end = start + length
        self.semantics = semantics


class BinaryView:
    """Bytearray-backed view with segments, sections, functions, symbols, data variables,
    named types, metadata, comments and an undo journal."""

    def __init__(
        self,
        data: bytes = b"",
        *,
        arch: Optional[Architecture] = None,
        segments: Sequence[Segment] = (),
        sections: Sequence[Section] = (),
        file: Optional[FileMetadata] = None,
        view_type: str = "Raw",
        image_base: int = 0,
    ) -> None:
        self._data = bytearray(data)
        self.arch = arch or Architecture()
        self.platform = Platform(arch=self.arch)
        self.segments = list(segments)
        self.sections = {section.name: section for section in sections}
        self.file = file or FileMetadata("fake.bin")
        self.view_type = view_type
        self.image_base = image_base
        self.start = image_base
        self._functions: Dict[int, Function] = {}
        self._symbols: Dict[int, Symbol] = {}
        self._data_vars: Dict[int, DataVariable] = {}
        self.types: Dict[str, Type] = {}
        self.metadata: Dict[str, Any] = {}
        self.comments: Dict[int, str] = {}
        self.transactions: List[str] = []
        self.analysis_updates = 0
        self.renames: List[Tuple[int, str]] = []
        self._journal: List[Tuple[Any, ...]] = []

    # bytes --------------------------------------------------------------------

    def _offset(self, addr: int) -> Optional[int]:
        if not self.segments:
            return addr - self.image_base
        for segment in self.segments:
            if segment.start <= addr < segment.start + segment.data_length:
                return segment.data_offset + (addr - segment.start)
        return None

    def read(self, addr: int, length: int) -> bytes:
        out = bytearray()
        for index in range(max(0, length)):
            offset = self._offset(addr + index)
            if offset is None or not 0 <= offset < len(self._data):
                break
            out.append(self._data[offset])
        return bytes(out)

    def write(self, addr: int, data: bytes) -> int:
        written = 0
        for index, value in enumerate(bytes(data)):
            offset = self._offset(addr + index)
            if offset is None or not 0 <= offset < len(self._data):
                break
            self._data[offset] = value
            written += 1
        return written

    def __len__(self) -> int:
        return len(self._data)

    # functions and symbols ------------------------------------------------------

    def add_function(self, start: int, name: Optional[str] = None, **kwargs: Any) -> Function:
        function = Function(self, start, name, **kwargs)
        self._functions[start] = function
        if start not in self._symbols:
            self._symbols[start] = function.symbol
        return function

    @property
    def functions(self) -> List[Function]:
        return [self._functions[address] for address in sorted(self._functions)]

    def get_function_at(self, addr: int, plat: Any = None) -> Optional[Function]:
        return self._functions.get(addr)

    def get_functions_containing(self, addr: int, plat: Any = None) -> List[Function]:
        function = self._functions.get(addr)
        return [] if function is None else [function]

    def define_user_symbol(self, symbol: Symbol) -> None:
        self._symbols[symbol.address] = symbol

    define_auto_symbol = define_user_symbol

    def get_symbol_at(self, addr: int, namespace: Any = None) -> Optional[Symbol]:
        return self._symbols.get(addr)

    def get_symbol_by_raw_name(self, name: str, namespace: Any = None) -> Optional[Symbol]:
        for symbol in self._symbols.values():
            if symbol.raw_name == name:
                return symbol
        return None

    @property
    def symbols(self) -> Dict[str, List[Symbol]]:
        result: Dict[str, List[Symbol]] = {}
        for symbol in self._symbols.values():
            result.setdefault(symbol.raw_name, []).append(symbol)
        return result

    def define_data_var(self, addr: int, var_type: Type, name: Optional[str] = None) -> DataVariable:
        variable = DataVariable(self, addr, var_type)
        self._data_vars[addr] = variable
        if name is not None:
            self._symbols[addr] = Symbol(SymbolType.DataSymbol, addr, name)
        return variable

    def get_data_var_at(self, addr: int) -> Optional[DataVariable]:
        return self._data_vars.get(addr)

    def get_type_by_name(self, name: str) -> Optional[Type]:
        return self.types.get(str(name))

    # metadata, comments ---------------------------------------------------------

    def store_metadata(self, key: str, md: Any, flags: Any = None, isAuto: Optional[bool] = None) -> None:  # noqa: N803 - real API name
        self.metadata[key] = copy.deepcopy(md)

    def query_metadata(self, key: str) -> Any:
        if key not in self.metadata:
            raise KeyError(key)
        return copy.deepcopy(self.metadata[key])

    def remove_metadata(self, key: str) -> None:
        self.metadata.pop(key, None)

    def set_comment_at(self, addr: int, comment: str) -> None:
        self.comments[addr] = comment

    def get_comment_at(self, addr: int) -> str:
        return self.comments.get(addr, "")

    # analysis and undo ------------------------------------------------------------

    def update_analysis(self) -> None:
        self.analysis_updates += 1

    def show_markdown_report(self, title: str, contents: str, plaintext: str = "") -> None:
        reports.append({"kind": "markdown", "title": title, "contents": contents, "plaintext": plaintext, "view": self})

    def update_analysis_and_wait(self) -> None:
        self.analysis_updates += 1

    @contextlib.contextmanager
    def undoable_transaction(self) -> Iterator[None]:
        """Commits on success; reverts variable renames made inside on an exception (like the real API)."""
        mark = len(self._journal)
        self.transactions.append("begin")
        try:
            yield
        except BaseException:
            for _, function, var, old_name, old_type, previous in reversed(self._journal[mark:]):
                var._name = old_name
                var._type = old_type
                if previous is None:
                    function.user_vars.pop(var, None)
                else:
                    function.user_vars[var] = previous
            del self._journal[mark:]
            self.transactions.append("revert")
            raise
        self.transactions.append("commit")


class BinaryViewType:
    initial_analysis_callbacks: List[Callable[[BinaryView], None]] = []

    @staticmethod
    def add_binaryview_initial_analysis_completion_event(callback: Callable[[BinaryView], None]) -> None:
        BinaryViewType.initial_analysis_callbacks.append(callback)

    @staticmethod
    def add_binaryview_finalized_event(callback: Callable[[BinaryView], None]) -> None:
        pass


FakeBinaryView = BinaryView
FakeFunction = Function
FakeVariable = Variable


def reset() -> None:
    """Forget every recorded registration, setting, log line, prompt answer, report and task."""
    PluginCommand.reset()
    Settings.reset_all_state()
    log_messages.clear()
    _answers.clear()
    interaction_calls.clear()
    reports.clear()
    message_boxes.clear()
    BackgroundTaskThread.started.clear()
    BackgroundTaskThread.cancel_after_updates = None
    BinaryViewType.initial_analysis_callbacks.clear()
    _state["ui"] = False
