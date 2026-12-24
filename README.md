# Quick Rename

Deterministic, rule-based names for Binary Ninja's automatically named variables
(`var_18`, `rax_1`, `arg2` ...), derived from the code around them. The rules follow
the variable renaming that Hex-Rays describes for the IDA Pro decompiler (see
[Prior art](#prior-art)). The names come from fixed rules, with no language model and
no network access, so the same function always gets the same names.

Before:

```c
var_18 = "C:\\Windows\\win.ini";
rax_1 = CreateFileA(var_18, 0x80000000, 1, 0, 3, 0x80, 0);
var_20 = rax_1;
ReadFile(var_20, &var_118, 0x100, &var_24, 0);
CloseHandle(var_20);
rax_2 = strlen(&var_118);
```

After *Plugins > Quick Rename > Rename Variables*:

```c
str_c_windows_win_ini = "C:\\Windows\\win.ini";
hFile_2 = CreateFileA(str_c_windows_win_ini, 0x80000000, 1, 0, 3, 0x80, 0);
hFile = hFile_2;
ReadFile(hFile, &Buffer, 0x100, &NumberOfBytesRead, 0);
CloseHandle(hFile);
len = strlen(&Buffer);
```

`var_20` is named first because the parameter rule has priority over the return
value rule, so `rax_1` gets the suffixed name. `var_20` is also passed to
`CloseHandle`, whose parameter `hObject` is generic, so the specific `hFile` wins.
A generic parameter name is only a fallback for any rule: in
`rax_1 = CreateFileW(...); CloseHandle(rax_1)` the return value name `hFile` wins over
`hObject`, and `rax = malloc(n); free(rax)` gives `mem`, not `ptr`.

## Installation

Install Quick Rename in Binary Ninja with *Plugins > Manage Extensions*, or clone this
repository into Binary Ninja's user plugins folder (*Plugins > Open Plugin Folder...*)
and restart Binary Ninja.

## Where the commands are

All commands are in the *Plugins > Quick Rename* menu, in the same submenu of the
right-click menu, and in the command palette (Ctrl+P, or Cmd+P on macOS; type
"Quick Rename"). To give *Rename Variables* a shortcut, open
*Edit > Preferences > Keybindings* (or the command palette entry *Keybindings*),
search for "Quick Rename" and record a key.

## Rules

The rules run over the function's High Level IL in this order, which is also their
priority: a variable keeps the first name it is given. The rules are repeated until
no new name appears (at most 10 passes). Each rule has a setting with the title
shown here; the preview shows the same titles, the evidence for each name and the
settings that turn the rules off.

| Rule | Setting | What it does |
|---|---|---|
| Name Entry Point Parameters | `quick_rename.rules.selfSignature` | Names the function's own parameters when its name has a known signature: `main` (`argc`, `argv`, `envp`), `wmain`, `WinMain`, `wWinMain`, `DllMain`, `DllEntryPoint`, `ServiceMain`, `DriverEntry`, and any function in your signature file. It comes first, so `DllMain`'s first parameter stays `hinstDLL` even when it is passed to another function. |
| Name Resolved Function Pointers | `quick_rename.rules.resolvedImport` | `p = GetProcAddress(h, "VirtualAlloc")` names `p` `pfnVirtualAlloc` (the prefix is `quick_rename.resolvedFunctionPrefix`). Also `dlsym`, `dlvsym`, `GetProcAddressForCaller`, `MmGetSystemRoutineAddress`, `RtlFindExportedRoutineByName`, `FltGetRoutineAddress`, `NdisGetRoutineAddress` and `LdrGetProcedureAddress` (whose fourth argument receives the address), with the name given directly or through a variable holding the string (also one set by `RtlInitUnicodeString`). Calls through the variable then use the resolved function's parameter and return names: `p(0, 0x1000, 0x3000, 4)` returning into `x` names `x` `mem`. |
| Name String Variables | `quick_rename.rules.stringConst` | `x = "/etc/fstab"` names `x` `str_etc_fstab`. The same applies to the destination of `strcpy`, `memcpy`, `sprintf`, `swprintf`, `lstrcpy`, `lstrcpyW`, `StringCchCopyW`, `StringCchPrintfExW`, `RtlStringCchCopyW`, `RtlInitUnicodeString`, `RtlCreateUnicodeString` and similar functions (also as `__builtin_` intrinsics) when the source is a literal. printf conversions are dropped; paths keep their last four words, other text its first four. Cyrillic and Greek text is transliterated (the Russian greeting "privet", written in Cyrillic, gives `str_privet`); text in other scripts gives `str_u` and six hex digits of a hash, so different strings get different names. |
| Name Arguments After Parameters | `quick_rename.rules.calleeParam` | `ReadFile(x, ...)` names `x` `hFile`. For `f(&x)` one pointer prefix is removed from the parameter name (`lpNumberOfBytesRead` gives `NumberOfBytesRead`). When `x` is passed to several functions, a specific parameter name beats a generic one from `quick_rename.genericParameterNames` (`hObject`, `ptr`, `buf`, `dest` ...), then the name seen most often wins, then the first one. A generic name is used only when no other rule names the variable, not even in a later pass (generic names are applied after a pass that found no other name), so a return value, member or stored-in name beats it (`x = VirtualAlloc(...); memcpy(x, ...)` gives `mem`, not `dest`). Parameter names shorter than two characters are not used. |
| Name Return Values | `quick_rename.rules.returnValue` | `x = f(...)` names `x` after `f`: the return name of `f` if one is known (`malloc` gives `mem`, `fopen` gives `fp`, `CreateFileW` gives `hFile`, `sprintf` gives `len`), otherwise `f` without a leading Get, Create, Alloc, Allocate or Open word (`GetProcAddress` gives `ProcAddress`), otherwise `f_result` (see `quick_rename.returnValueFallback`). A function that returns one of its arguments (`strcpy`, `memcpy`, `memset`, `strcat` ...) makes `x` a copy of that argument once the argument has a name, and never gives `strcpy_result`. Objective-C methods are named after the selector (`-[NSData dataWithContentsOfFile:]` gives `data`, `-[NSString initWithFormat:]` gives `string`; for `objc_msgSend` the selector argument is used). Calls of unnamed functions such as `sub_401000` are ignored, unless *Rename Variables in All Functions* (or *in This Function and Its Callees*) already processed that function and every `return` in it gives the same variable with a specific name: `rax = sub_401000()` then gets that name (`hFile` when `sub_401000` returns the result of `CreateFileW`). Generic, generated and numbered names (`hFile_2`) and names made from a callee's own name (`ProcAddress`, `f_result`) are not passed on. |
| Name Structure Loads | `quick_rename.rules.fieldSource` | `x = obj->hWnd` (or `x = &obj->buffer`) names `x` after the member. An element of a member array gets the singular (`x = obj->items[i]` gives `item`), a value loaded through a pointer member loses one pointer prefix (`x = *obj->ppName` gives `pName`). Generated member names (`field_8`, `__offset(0x8)`) are not used and an `m_` prefix is dropped. |
| Propagate Names Through Copies | `quick_rename.rules.copyPropagation` | `x = y` where `y` has a name that is not generated gives `x` the same name (with a suffix, see below); `y` may also be a named global (`x = g_hInstance` gives `hInstance`, `x = stderr` gives `stderr_2`). Chains of copies are followed. With `quick_rename.copyPropagationBackward`, `x = y` where `x` has a name and `y` is written only once names `y` as well: in `rax_1 = sub_401000(); var_20 = rax_1; ReadFile(var_20, ...)` both get a name. |
| Name Values Stored in Structures | `quick_rename.rules.fieldSink` | `ctx->hFile = x` names `x` `hFile`. Loads from members have priority. |
| Prefix Pointer Names (off by default) | `quick_rename.rules.pointerPrefix` | Adds `p_` (`pp_` for pointers to pointers) to new names of pointer-typed variables, unless the name already starts with a pointer or handle prefix such as `p`, `lp`, `psz` or `h`. |

Casts are looked through: `x = (int32_t)y` counts as a copy and `f((char*)x)` as
passing `x`. A structure passed by reference counts as passing the variable, and
for `edx:eax = f()` the low half receives the return value name.

## Which variables are renamed

A variable may be renamed when its name is one Binary Ninja generated:

- `var_<hex>`, `arg_<hex>`, `arg<N>`, `temp<N>` and `cond:<N>`;
- for a variable that lives in a register, a register name of the function's
  architecture, such as `rax`, `eax_1`, `x0_2`, `$v0`, `r3_1`. The register names come
  from Binary Ninja's own description of the architecture, so every architecture is
  covered; register names that are also ordinary words (`fp`, `ip`, `lo`, `hi`, `ch`,
  `si`, `fs`, `zero` ...) count only with a numeric suffix;
- each optionally followed by `_N` (split variables).

Names you gave and names from the function's prototype are never changed. Names Binary
Ninja derived itself without anyone choosing them, including names from debug
information, are kept unless `quick_rename.renameAnalysisNames` is on; with it on,
Quick Rename may rename those variables too. A variable you retyped keeps its
generated name and still counts as unnamed. A generated-looking name you chose
yourself is respected when it is not the default name of the variable's own storage,
such as `rax` for a stack variable, `var_18` for a register, `var_40` for the stack
variable at offset -0x18 (whose default is `var_18`) or `arg3` for the first
parameter. If two variables share a name, neither is renamed.

New names use only ASCII letters, digits and the underscore, are at most 64
characters long, and never look generated themselves. C and C++ keywords and common
type names get a trailing underscore (`char_`). When a name is already used by
another variable, by the function itself, by a function it calls or by a global it
uses, the new name gets a numeric suffix: `hFile_2`, `hFile_3` ... A name whose
suffixed forms would look generated (`var_2`) is not used.

## Running again and undoing

Quick Rename records the names it gives in the function's metadata. Running it again
(for example after editing the signature file, changing settings or giving a callee a
prototype) may refine those names; a name that is still the best one stays as it is.
Names you change by hand afterwards are yours and are never touched again.

Every command that renames is one undo step (*Edit > Undo*). Once undo is no longer
practical, *Reset Quick Rename Names* restores the names variables had before Quick
Rename renamed them, for one function or (with *Reset Quick Rename Names in All
Functions*) for all of them. Variables you renamed by hand since then keep your names.

## Where parameter names come from

For each called function the first of these that knows it is used:

1. the signature file set in `quick_rename.signatureFile` (so it can correct a wrong
   type library, also when Binary Ninja's type is stored under a decorated name such as
   `_fopen` or `__imp_CreateFileW` and the file names the plain function);
2. the parameter names in Binary Ninja's own type of the called function (from type
   libraries or a prototype you set), unless `quick_rename.useBinaryNinjaTypes` is off.
   Calls through function pointers use the pointer's type: a typed variable, a vtable
   or COM interface member (`obj->lpVtbl->QueryInterface(...)`, known as
   `IUnknownVtbl::QueryInterface`, so a signature file can name it too) or a dispatch
   table. Generated parameter names such as `arg1` and `this` are ignored. During
   *Rename Variables in All Functions* the functions are processed callees first, so
   the parameter names a function just got are used for its callers;
3. the built-in list of 621 C library, POSIX, glibc (`__*_chk`), Microsoft C runtime,
   Win32 (kernel32, user32, advapi32, ws2_32, wininet, winhttp, shell32, shlwapi, ole32,
   oleaut32, bcrypt), native API and kernel functions. Its parameter names follow the public
   documentation: the Linux man pages, the Linux Standard Base and Microsoft's Win32
   and Windows Driver Kit reference. The two undocumented loader functions
   `LdrGetProcedureAddress` and `GetProcAddressForCaller` use the parameter names of
   the documented `GetProcAddress` (`hModule`, `lpProcName`) and plain descriptive
   words. Windows functions are listed under their `W` name and also match the `A`
   name; kernel32's unsuffixed `lstrcpy`, `lstrlen` ... are listed as well.

Import decorations are ignored when looking a function up: `__imp_`, `j_`,
`@plt`, symbol versions (`@@GLIBC_2.2.5`), stdcall suffixes (`_CreateFileW@28`), a
leading underscore, `__isoc99_`, `__builtin_` and a `pfn` prefix (a variable you named
`pfnCreateFileW` is called like `CreateFileW`). A native routine is also found under its
other documented entry point: `ZwCreateFile` uses the entry for `NtCreateFile` and the
other way round. Each source above is searched under all these names before the next
source is consulted.

## Commands

Commands marked (function) work on the function in the current view. *Rename Variables
on This Line* needs a selected High Level IL line; the others need only an open file.

- *Rename Variables* (function) renames the variables of the current function in one
  undo step. When nothing could be renamed a message says why; when some names could
  not be applied, or there are notes about the function, a report lists them (see
  `quick_rename.showReportAfterRenaming`). Problems of the signature file are shown
  once for each version of the file (and logged on every run; *Check Signature
  File...* lists them all). When Binary Ninja skipped the analysis of the function, it
  offers to analyse it.
- *Rename Variables on This Line*, from the right-click menu of a High Level IL line,
  renames only the variables used on that line, using the whole function as context.
- *Preview Renames* (function) shows the names the rules would give, which rule gave
  each name and the evidence for it (the call and argument, the string, the member, the
  copy), the settings of those rules and which proposals were rejected, without
  changing anything. The function address in the report is a link.
- *Apply Selected Renames...* (function) lists the proposed names with checkboxes and
  applies only the checked ones (one undo step).
- *Rename Variables in All Functions* asks for confirmation (see
  `quick_rename.confirmAllFunctions`), then renames the variables of every function in
  a cancellable background task; all renames are one undo step. A summary report is
  shown when it finishes: each function links to its address, functions without HLIL
  are listed with the reason and names that could not be applied are listed with
  theirs. If you cancel, the renames made so far are kept and one Undo reverts them.
  If an error stops the whole run, nothing is changed and a message says so; an error
  in one function is reported for that function and the others are still renamed.
- *Rename Variables in This Function and Its Callees* (function) does the same run for
  the current function and every function it calls, directly or indirectly.
- *Preview Renames in All Functions* does the same run without changing anything; the
  report shows how many variables would be renamed in each function.
- *Reset Quick Rename Names* (function) and *Reset Quick Rename Names in All Functions*
  restore the earlier names, as described in
  [Running again and undoing](#running-again-and-undoing).
- *Check Signature File...* reads the configured signature file (or asks for one) and
  reports how many prototypes it contains and where the problems are. A file you chose
  can then be made the signature file.
- *Export Built-in Signatures...* saves the built-in list as a signature file, a
  starting point for your own.
- *Export Function Model...* (function) saves the model the rules see for the current
  function as JSON, so a wrong name can be reported without sharing the binary. The
  model contains the function's string literals, the names of the functions and
  globals it uses and its variable types: review it before sharing it.

## Settings

All settings can be set for the user, for a project and for a single file (the
resource scope), so each database can have its own signature file and rules.

| Setting | Default | Meaning |
|---|---|---|
| `quick_rename.rules.selfSignature` | on | Name Entry Point Parameters. |
| `quick_rename.rules.resolvedImport` | on | Name Resolved Function Pointers. |
| `quick_rename.rules.stringConst` | on | Name String Variables. |
| `quick_rename.rules.calleeParam` | on | Name Arguments After Parameters. |
| `quick_rename.rules.returnValue` | on | Name Return Values. |
| `quick_rename.rules.fieldSource` | on | Name Structure Loads. |
| `quick_rename.rules.copyPropagation` | on | Propagate Names Through Copies. |
| `quick_rename.rules.fieldSink` | on | Name Values Stored in Structures. |
| `quick_rename.rules.pointerPrefix` | off | Prefix Pointer Names. |
| `quick_rename.copyPropagationBackward` | on | Propagate Names Backward Through Copies. Also name the source of a copy whose destination has a name. |
| `quick_rename.genericParameterNames` | `hObject`, `ptr`, `buf`, `dest`, `src`, `data` ... | Generic Parameter Names. Parameter names that are only a fallback: specific parameter names and the names of the other rules win. |
| `quick_rename.resolvedFunctionPrefix` | `pfn` | Resolved Function Prefix. Prefix for resolved function pointers (empty: the function's name). |
| `quick_rename.returnValueFallback` | on | Fallback Return Value Names. Use `f_result` when a called function has no better name. |
| `quick_rename.useBinaryNinjaTypes` | on | Use Parameter Names From Types. Use parameter names from Binary Ninja's types of called functions. |
| `quick_rename.signatureFile` | empty | Signature File. Path of a signature file: a regular file on a local disk. Network paths (`\\server\share\...`, `//server/...`) and device paths are refused without being opened, also when a database sets them, and the rename goes on without the file. |
| `quick_rename.renameAnalysisNames` | off | Also Rename Names Binary Ninja Chose. Also rename variables whose names Binary Ninja chose (includes debug information names). |
| `quick_rename.maxPasses` | 10 | Maximum Passes. Maximum number of passes (1 to 10). |
| `quick_rename.showReportAfterRenaming` | off | Show Report After Renaming. Show the report of Rename Variables even when everything was applied. |
| `quick_rename.confirmAllFunctions` | on | Confirm Renaming All Functions. Ask before renaming or resetting all functions. |
| `quick_rename.skipLibraryFunctions` | on | Skip Library Functions. Leave library functions (signature or WARP matches) alone in runs over all functions. |
| `quick_rename.allFunctionsSweeps` | 1 | Sweeps Over All Functions. Sweeps over all functions (1 to 3); stops early when a sweep renames nothing. |
| `quick_rename.renameAfterAnalysis` | off | Rename After Initial Analysis. Rename all functions automatically when the initial analysis of a file finishes. This happens once per file: the database remembers it (view metadata `quick_rename.state`; a mark that the first release stored as `quick_rename.autoRan` is still honoured and moves to the new key the next time it changes), so reopening a saved database does not rename again, not even after *Reset Quick Rename Names in All Functions*. A run that fails before its renames are committed (they are rolled back) is forgotten, so the next initial analysis of the file tries again. |

## Signature files

A signature file holds C function prototypes, each ending with `;`. An optional
`-> name` after the parameter list sets the name for a variable that receives the
return value; without it a built-in return name is kept. `-> =param` says that the
function returns that parameter, so the variable receiving the result is a copy of
the argument.

```c
// comments, preprocessor lines, typedefs, structure definitions
// and function bodies are skipped, so a header can be used as it is
HANDLE WINAPI MyOpen(_In_ LPCWSTR lpPath, DWORD dwMode) -> hThing;
int parse_config(const char *config_path, struct config *out_config);
void (*set_handler(int sig, void (*handler)(int)))(int);
char *my_strcpy(char *dst, const char *src) -> =dst;
```

Unnamed parameters, `...`, arrays, function pointers, SAL annotations,
`__attribute__`/`__declspec` and C++ qualified names (`IUnknownVtbl::QueryInterface`)
are understood. Malformed prototypes are reported with their line and column and
skipped; the rest of the file is still used. A string literal longer than 4096
characters counts as unterminated, so the statement holding it is skipped. Files
are read as UTF-8, or as UTF-16/UTF-32 when they start with a byte order mark, and
may be up to 8 MiB; at most 2,000,000 tokens (about 5 MiB of typical prototypes)
are read, and the rest of a larger file is reported and ignored.

## Limitations

- The rules only see High Level IL. Functions whose analysis was skipped (for
  example because they are too large) are not renamed until they are analysed.
- Names are heuristics and can be wrong: a `Get...` function that returns a status
  rather than the thing it names still gives a name such as `WindowRect` (from
  `GetWindowRect`, which returns a BOOL).
- Data flow is limited to direct copies and stores; values passed through memory or
  returned through output parameters other than `&x` are not followed.
- *Rename Variables on This Line* works on the selected line, not on a single token:
  Binary Ninja passes plugin commands the line, not the token under the cursor.
- Swift names are not demangled into selectors the way Objective-C methods are.
- Extremely large functions are only partly analysed (500,000 expression nodes,
  100,000 statements); the report says so. Lists read from Binary Ninja are read up to
  a limit (65,536 variables, 256 call arguments, 4096 structure members, 128 prototype
  parameters); a longer list is noted in the report and logged as a warning. A subexpression nested more than about
  110 levels deep, or a statement that cannot be modelled, is skipped on its own and
  the rest of the function is still analysed; the report counts them.
- A variable without a type cannot be renamed through the API and is reported as not
  applied.

## Prior art

Quick Rename owes its idea, its name and most of its rules to the work below, with
thanks to their authors. It is a small, independent helper that covers only part of
what these tools do.

- The Hex-Rays decompiler of [IDA Pro](https://hex-rays.com/ida-pro) (Hex-Rays SA,
  proprietary license) renames placeholder variables automatically since IDA 7.6, and
  its *Quick Rename* action (Shift+N) carries names across assignments. Igor
  Skochinsky describes the rules in
  [Igor's tip of the week #76: Quick Rename](https://hex-rays.com/blog/igors-tip-of-the-week-76-quick-rename):
  names from the parameter a variable is passed to, from the called function, from a
  string constant, from structure members and from the other side of an assignment,
  with a numeric suffix when a name is taken. This plugin's name and most of its rules
  follow that description, and the `/etc/fstab` example above is theirs.
- [Binary Ninja](https://binary.ninja) (Vector 35 Inc., proprietary license) itself
  names variables after the parameters of the functions they are passed to since
  [version 3.5](https://binary.ninja/2023/09/15/3.5-expanded-universe.html)
  ("Automatic Variable Naming"); Quick Rename keeps those names unless
  `quick_rename.renameAnalysisNames` is on. Vector 35's
  [Sidekick](https://docs.sidekick.binary.ninja/) add-on (commercial) suggests
  variable names with a language model.
- The feature request
  [Quick Rename/Automatic Renaming similar to IDA (#2967)](https://github.com/Vector35/binaryninja-api/issues/2967)
  by agnosticlines in the Binary Ninja API repository set out these rules for Binary
  Ninja.
- The built-in parameter names come from public documentation: the
  [Linux man-pages project](https://www.kernel.org/doc/man-pages/) (each page carries
  its own license), the [Linux Standard Base](https://refspecs.linuxfoundation.org/lsb.shtml)
  (Linux Foundation) and Microsoft's
  [Win32](https://learn.microsoft.com/windows/win32/api/) and
  [Windows Driver Kit](https://learn.microsoft.com/windows-hardware/drivers/ddi/)
  reference. The list holds only function names, parameter types and parameter
  names, written for this plugin.

No code from these projects is used; this implementation follows the public Hex-Rays
description of the renaming rules and the public API documentation listed above, and
no header file or documentation text is copied. Quick Rename is not affiliated with or
endorsed by Hex-Rays SA, Vector 35 Inc., the Linux man-pages project, the Linux
Foundation or Microsoft.

## Development

The logic lives in `quick_rename/core` (standard library only, no Binary Ninja
imports); `bn_adapter.py` converts HLIL to the core's models and writes names back,
and `plugin.py` registers the commands and settings. The tests run without Binary
Ninja against a stand-in for its API in `tests/fake_binaryninja`; when a Binary Ninja
installation is found, `tests/test_api_conformance.py` also checks the stand-in and
the API members the plugin uses against the real API's Python sources.

These are the commands CI runs on Python 3.10 to 3.13:

```
python -m pip install pytest "coverage[toml]"
python -m coverage run -m pytest tests/ -v
python -m coverage report
```

`coverage report` fails when the line and branch coverage of `quick_rename/core` is
below 90%. `python -m pytest tests/ -v` runs the tests without coverage.

| Environment variable | Effect |
|---|---|
| `BN_API_PATH` | Binary Ninja's `python` directory (the one holding the `binaryninja` package), for `tests/test_api_conformance.py` when the installation is not in a default location. |
| `QUICK_RENAME_PERF` | Set to any non-empty value to also check the wall-clock budgets of the tests that bound the work of the parsers and the engine (off by default, as shared CI runners are too slow for fixed budgets). |

`.github/workflows/release.yml` is the release workflow of Vector 35's
[sample_plugin](https://github.com/Vector35/sample_plugin) (MIT license), copied
unchanged as that project invites plugin authors to do.

## License

MIT, see [LICENSE](LICENSE).
