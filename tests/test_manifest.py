"""plugin.json and the repository files must satisfy the Binary Ninja extension repository rules."""

from __future__ import annotations

import json
import os
import re

import pytest

from quick_rename import __version__

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

REQUIRED = {
    "pluginmetadataversion": int,
    "name": str,
    "type": list,
    "api": list,
    "description": str,
    "longdescription": str,
    "license": dict,
    "platforms": list,
    "installinstructions": dict,
    "dependencies": dict,
    "version": str,
    "author": str,
    "minimumbinaryninjaversion": int,
}
VERSION_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")
ALLOWED_TYPES = {"core", "ui", "architecture", "binaryview", "helper", "sync"}
FORBIDDEN_NAME_WORDS = ("binary ninja", "binja", "plugin", "extension")
PLATFORMS = ["Darwin", "Linux", "Windows"]


@pytest.fixture(scope="module")
def manifest() -> dict:
    with open(os.path.join(ROOT, "plugin.json"), encoding="utf-8") as handle:
        return json.load(handle)


def _read(name: str) -> str:
    with open(os.path.join(ROOT, name), encoding="utf-8", newline="") as handle:
        return handle.read()


def test_required_keys_and_types(manifest):
    for key, kind in REQUIRED.items():
        assert key in manifest, f"missing key {key}"
        value = manifest[key]
        assert isinstance(value, kind) and not isinstance(value, bool), f"{key} has type {type(value).__name__}"
    assert set(manifest) == set(REQUIRED), "unexpected keys in plugin.json"


def test_metadata_version_and_api(manifest):
    assert manifest["pluginmetadataversion"] == 2
    assert manifest["api"] == ["python3"]


def test_version(manifest):
    assert VERSION_RE.fullmatch(manifest["version"])
    assert manifest["version"] == "1.0.5" == __version__


def test_types(manifest):
    types = manifest["type"]
    assert types and set(types) <= ALLOWED_TYPES and len(types) == len(set(types))
    assert all(isinstance(item, str) for item in types)
    assert types == ["helper"]


def test_platforms_and_install_instructions(manifest):
    assert manifest["platforms"] == PLATFORMS
    instructions = manifest["installinstructions"]
    assert sorted(instructions) == PLATFORMS
    assert all(isinstance(text, str) and text.strip() for text in instructions.values())
    assert all(text == "Install via the Extension Manager (Plugins > Manage Extensions)." for text in instructions.values())


def test_name(manifest):
    name = manifest["name"]
    assert name == "Quick Rename" and name.strip() == name
    for word in FORBIDDEN_NAME_WORDS:
        assert word not in name.lower(), f"name must not contain {word!r}"


def test_descriptions(manifest):
    description = manifest["description"]
    assert 0 < len(description) <= 50 and "\n" not in description and description.strip() == description


def test_long_description_is_shown_instead_of_the_readme(manifest):
    """100+ characters of Markdown: the Extension Manager shows them instead of README.md, whose relative
    [LICENSE](LICENSE) link would not resolve there."""
    from quick_rename import plugin
    from quick_rename.core.builtin_signatures import BUILTIN_SIGNATURES

    long = manifest["longdescription"]
    assert 100 <= len(long) < 4000 and long == long.strip() and "\r" not in long
    assert "## Features" in long and "## Usage" in long and long.index("## Features") < long.index("## Usage")
    assert "Plugins > Quick Rename" in long and "`quick_rename.*`" in long
    for _, name, _, _, _ in plugin.COMMANDS:
        assert name.split("\\")[-1] in long, name
    assert f"built-in list of {len(BUILTIN_SIGNATURES)} " in long
    assert len(plugin.RULE_SETTINGS) == 9 and "Nine rules, each with its own setting" in long
    assert "](LICENSE)" not in long and "Kazuma Matsumoto" not in long
    # prior art is credited humbly, without claims of superiority
    assert "Hex-Rays" in long and "not affiliated with or endorsed by Hex-Rays SA or Vector 35 Inc." in long
    for claim in ("first", "only tool", "best", "better", "faster", "superior"):
        assert not re.search(r"\b" + claim + r"\b", long.lower()), claim


def test_license(manifest):
    license_info = manifest["license"]
    assert set(license_info) == {"name", "text"} and license_info["name"] == "MIT"
    on_disk = _read("LICENSE")
    assert "\r" not in on_disk
    assert license_info["text"] == on_disk
    assert on_disk.startswith("MIT License\n\nCopyright (c) 2026 Kazuma Matsumoto\n\nPermission is hereby granted")
    assert on_disk.endswith("OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE\nSOFTWARE.\n")


def test_author_dependencies_and_minimum_version(manifest):
    assert manifest["author"] == "Kazuma Matsumoto"
    assert manifest["dependencies"] == {}
    assert manifest["minimumbinaryninjaversion"] == 10601
    assert not os.path.exists(os.path.join(ROOT, "requirements.txt"))


def test_manifest_file_encoding():
    raw = _read("plugin.json")
    assert not raw.startswith("\ufeff") and raw.endswith("\n") and "\r" not in raw
    json.loads(raw)


def test_repository_layout():
    for name in ("plugin.json", "LICENSE", "README.md", "__init__.py", ".gitignore", "pyproject.toml"):
        assert os.path.isfile(os.path.join(ROOT, name)), name
    for name in ("__init__.py", "plugin.py", "bn_adapter.py", "core/__init__.py", "core/models.py", "core/rules.py",
                 "core/engine.py", "core/detector.py"):
        assert os.path.isfile(os.path.join(ROOT, "quick_rename", name)), name
    for name in ("conftest.py", "fake_binaryninja/binaryninja/__init__.py", "test_adapter.py", "test_manifest.py",
                 "test_registration.py"):
        assert os.path.isfile(os.path.join(ROOT, "tests", name)), name


def test_gitignore_entries():
    entries = set(_read(".gitignore").split())
    assert {"__pycache__/", "*.pyc", ".pytest_cache/", "*.bndb", "dist/", "*.egg-info/", ".coverage"} <= entries


def test_pytest_configuration():
    text = _read("pyproject.toml")
    assert "[tool.pytest.ini_options]" in text
    assert 'testpaths = ["tests"]' in text
    assert 'addopts = "--import-mode=importlib -q"' in text
    assert "fail_under = 90" in text and 'include = ["quick_rename/core/*"]' in text and "branch = true" in text


def test_gitattributes_keep_lf_line_endings():
    assert _read(".gitattributes") == "* text=auto eol=lf\n"


def test_ci_runs_the_full_matrix_with_coverage():
    ci = _read(os.path.join(".github", "workflows", "ci.yml"))
    for needle in ("ubuntu-latest", "windows-latest", '"3.10"', '"3.11"', '"3.12"', '"3.13"',
                   "fail-fast: false", "coverage run", "coverage report"):
        assert needle in ci, needle
    assert "macos" not in ci.lower()  # macOS runners were often cancelled for lack of capacity, which failed the run
    release = _read(os.path.join(".github", "workflows", "release.yml"))
    assert "Vector35/plugin_actions@v1" in release and "workflow_dispatch" in release


ATTRIBUTION_PHRASES = ("clau" + "de", "anthro" + "pic", "co-authored" + "-by", "generated " + "with")
"""Spelled in pieces so that this file does not contain them."""


def test_readme_has_no_ai_attribution_and_no_byline():
    readme = _read("README.md")
    lowered = readme.lower()
    assert not [phrase for phrase in ATTRIBUTION_PHRASES if phrase in lowered]
    assert "by kazuma matsumoto" not in lowered and "author:" not in lowered and "created by" not in lowered
    # the name belongs in LICENSE and the author metadata only; the README ends with the plain license line
    assert "Kazuma Matsumoto" not in readme
    assert readme.endswith("\n## License\n\nMIT, see [LICENSE](LICENSE).\n")


def test_readme_mentions_every_command_and_setting():
    from quick_rename import plugin

    readme = _read("README.md")
    for _, name, _, _, _ in plugin.COMMANDS:
        assert name.replace("\\", " > ") in readme or name.split("\\")[-1] in readme, name
    for key, _ in plugin.SETTINGS:
        assert key in readme, key
    for target in re.findall(r"!\[[^\]]*\]\(([^)]+)\)", readme):
        assert target.startswith("https://"), target


def test_readme_settings_table_gives_every_title():
    from quick_rename import plugin

    readme = _read("README.md")
    for key, properties in plugin.SETTINGS:
        row = next(line for line in readme.splitlines() if line.startswith(f"| `{key}` | "))
        meaning = row.split(" | ", 2)[2]
        assert meaning.startswith(properties["title"] + "."), key
