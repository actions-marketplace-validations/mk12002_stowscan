"""Tests for real parser paths that the fixtures don't exercise.

The bundled fixtures use requirements.txt/setup.py (PyPI) and a simple
Cargo.toml. These tests cover the *other* real manifest shapes those parsers
support — pyproject.toml (both PEP 621 and Poetry layouts), Cargo dict-form and
path dependencies, and the explicit build-script key — so a bug in those paths
can't hide behind a green suite.
"""

from __future__ import annotations

from stowscan.core.corpus import load_corpus
from stowscan.core.engine import scan
from stowscan.ecosystems.cargo_eco import CargoEcosystem
from stowscan.ecosystems.pypi_eco import PypiEcosystem


def _declared(eco_cls, tmp_path):
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    ctx = eco_cls().scan(tmp_path, files)
    return {p.name for p in ctx.declared}, ctx


# --- PyPI pyproject.toml (PEP 621 + Poetry) ---------------------------------


def test_pyproject_pep621_dependencies(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\n'
        'name = "app"\n'
        'version = "1.0.0"\n'
        'dependencies = ["requests>=2.31", "flask==3.0.0"]\n'
        '[project.optional-dependencies]\n'
        'dev = ["pytest>=8", "mypy"]\n',
        encoding="utf-8",
    )
    names, _ = _declared(PypiEcosystem, tmp_path)
    assert {"requests", "flask", "pytest", "mypy"} <= names


def test_pyproject_poetry_dependencies(tmp_path):
    (tmp_path / "pyproject.toml").write_text(
        '[tool.poetry]\n'
        'name = "app"\n'
        'version = "1.0.0"\n'
        '[tool.poetry.dependencies]\n'
        'python = "^3.11"\n'                # must be skipped (not a package)
        'requests = "^2.31"\n'              # string spec
        'flask = { version = "^3.0" }\n',   # dict spec
        encoding="utf-8",
    )
    names, _ = _declared(PypiEcosystem, tmp_path)
    assert "requests" in names and "flask" in names
    assert "python" not in names           # the python constraint is not a dep


def test_pyproject_typosquat_is_detected(tmp_path):
    # A squat declared only in pyproject.toml must still be caught end-to-end.
    (tmp_path / "pyproject.toml").write_text(
        '[project]\nname = "app"\nversion = "1.0.0"\n'
        'dependencies = ["reqeusts==1.0.0"]\n',
        encoding="utf-8",
    )
    r = scan(tmp_path, load_corpus(), generated_at="FIXED")
    assert any(f.rule_id == "R1" and f.package.name == "reqeusts" for f in r.findings)


def test_setup_py_install_requires_extracted(tmp_path):
    (tmp_path / "setup.py").write_text(
        "from setuptools import setup\n"
        "setup(name='app', install_requires=['requests==2.31.0', 'flask'])\n",
        encoding="utf-8",
    )
    names, _ = _declared(PypiEcosystem, tmp_path)
    assert "requests" in names and "flask" in names


# --- Cargo dict-form, path deps, explicit build key -------------------------


def test_cargo_dict_form_and_path_dependency(tmp_path):
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\n'
        '[dependencies]\n'
        'serde = { version = "1.0", features = ["derive"] }\n'  # dict form
        'localcrate = { path = "../local" }\n',                  # path dep: skipped
        encoding="utf-8",
    )
    names, _ = _declared(CargoEcosystem, tmp_path)
    assert "serde" in names
    assert "localcrate" not in names        # local path dependency is not a registry pkg


def test_cargo_explicit_build_script_key(tmp_path):
    (tmp_path / "custom_build.rs").write_text(
        'fn main() { println!("cargo:warning=inert"); }\n', encoding="utf-8"
    )
    (tmp_path / "Cargo.toml").write_text(
        '[package]\nname = "app"\nversion = "0.1.0"\nbuild = "custom_build.rs"\n'
        '[dependencies]\nserde = "1.0"\n',
        encoding="utf-8",
    )
    files = [p for p in tmp_path.rglob("*") if p.is_file()]
    ctx = CargoEcosystem().scan(tmp_path, files)
    # The explicitly-named build script must be picked up as an install script.
    assert any(s.file_path.endswith("custom_build.rs") for s in ctx.install_scripts)
