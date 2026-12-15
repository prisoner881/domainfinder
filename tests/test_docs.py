"""The documentation keeps up with the code: every setting, option, source,
data file, module and scoring weight is documented, with its real value."""

import dataclasses
import re
from pathlib import Path

import pytest

from domainfinder import __version__, verify
from domainfinder.config import Settings
from domainfinder.sources import ALL_SOURCES

ROOT = Path(__file__).resolve().parent.parent
PKG = ROOT / "src" / "domainfinder"
README = (ROOT / "docs" / "README.md").read_text(encoding="utf-8")
HANDOFF = (ROOT / "docs" / "HANDOFF.md").read_text(encoding="utf-8")
CHANGELOG = (ROOT / "docs" / "CHANGELOG.md").read_text(encoding="utf-8")
ENV_EXAMPLE = (ROOT / ".env.example").read_text(encoding="utf-8")


def variables() -> set[str]:
    return set(re.findall(r'_(?:env|int|bool)\(\s*"([A-Z_]+)"', (PKG / "config.py").read_text(encoding="utf-8")))


def options(capsys) -> set[str]:
    from domainfinder.cli import main

    with pytest.raises(SystemExit):
        main(["--help"])
    return set(re.findall(r"--[a-z][a-z-]+", re.sub(r"-\n\s+", "-", capsys.readouterr().out)))


def test_every_setting_is_in_the_readme_and_the_example_file():
    names = variables()
    assert len(names) > 20
    table = README[README.index("## Settings"):README.index("## Adding paid keys")]
    assert {n for n in names if f"`{n}`" not in table} == set()
    assert {n for n in names if not re.search(rf"^{n}=", ENV_EXAMPLE, re.M)} == set()
    stale = set(re.findall(r"\bDOMAINFINDER_[A-Z_]+", README + ENV_EXAMPLE + HANDOFF)) - names
    assert stale == set()


def test_documented_defaults_are_the_real_ones():
    code = (PKG / "config.py").read_text(encoding="utf-8")
    fields = {v: f for f, v in re.findall(r'(\w+)=[^\n]*?_(?:env|int|bool)\("([A-Z_]+)"', code)}
    defaults = {f.name: f.default for f in dataclasses.fields(Settings) if f.default is not dataclasses.MISSING}
    for name, shown in re.findall(r"^\| `(DOMAINFINDER_[A-Z_]+)` \| `?([^|`]+?)`? \|", README, re.M):
        want = defaults.get(fields.get(name, ""), None)
        if want is None or want == "":
            continue
        want = str(int(want)) if isinstance(want, (bool, int, float)) else str(want)
        assert shown == want, name


def test_every_option_is_in_the_readme(capsys):
    real = options(capsys)
    assert {o for o in real if not re.search(rf"{o}(?![a-z-])", README)} == set()
    stale = set(re.findall(r"(?<![a-z0-9-])--[a-z][a-z-]+[a-z]", README)) - real
    assert stale == set()


def test_every_source_data_file_and_module_is_documented():
    for c in ALL_SOURCES:
        assert f"`{c.name}`" in README and f"`{c.name}`" in HANDOFF, c.name
    for p in (PKG / "data").glob("*.txt"):
        assert p.name in README, p.name
    for p in PKG.rglob("*.py"):
        assert p.name == "__init__.py" or p.name in HANDOFF, p.name


def test_the_scoring_table_shows_the_real_weights():
    table = README[README.index("### 3. Scoring"):README.index("#### Evidence channels")]
    shown = {int(n.replace("−", "-")) for n in re.findall(r"−?\b\d+\b", "\n".join(
        row.rsplit("|", 2)[1] for row in table.splitlines() if row.startswith("|")))}
    assert {w for w in verify.WEIGHTS.values() if w not in shown} == set()


def test_the_handoff_and_changelog_name_this_version():
    assert f"| Released version | {__version__} |" in HANDOFF
    assert f"(release {__version__})" in HANDOFF
    assert f"## {__version__} — " in CHANGELOG
