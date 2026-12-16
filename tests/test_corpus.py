"""Corpus loading, normalization, and nearest-neighbor matching."""

from __future__ import annotations

from stowscan.core.corpus import (
    damerau_levenshtein,
    fold_separators,
    load_corpus,
    normalize_name,
    strip_npm_scope,
    substitution_kind,
)


def test_bundled_corpus_loads_all_ecosystems():
    c = load_corpus()
    for eco in ("npm", "pypi", "go", "cargo"):
        assert len(c.names(eco)) > 100, eco
    assert c.version != "unversioned"


def test_is_known_true_for_bundled_names():
    c = load_corpus()
    assert c.is_known("express", "npm")
    assert c.is_known("requests", "pypi")
    assert c.is_known("github.com/gin-gonic/gin", "go")
    assert c.is_known("serde", "cargo")


def test_is_known_false_for_squats():
    c = load_corpus()
    assert not c.is_known("expresz", "npm")
    assert not c.is_known("reqeusts", "pypi")


def test_pypi_separator_folding():
    # PyPI treats _ . - as equivalent.
    assert normalize_name("python_dateutil", "pypi") == normalize_name(
        "python-dateutil", "pypi"
    )
    c = load_corpus()
    assert c.is_known("python_dateutil", "pypi")  # bundled as python-dateutil


def test_npm_no_separator_folding():
    assert normalize_name("foo_bar", "npm") != normalize_name("foo-bar", "npm")


def test_nearest_finds_close_matches():
    c = load_corpus()
    matches = c.nearest("expres", "npm", max_distance=2)
    names = [m[0] for m in matches]
    assert "express" in names


def test_nearest_empty_for_far_names():
    c = load_corpus()
    assert c.nearest("zzzqqqxxxwww", "npm", max_distance=2) == []


def test_top_tier():
    c = load_corpus()
    assert c.is_top_tier("lodash", "npm")  # near the top of npm.txt


def test_damerau_levenshtein_basic():
    assert damerau_levenshtein("abc", "abc") == 0
    assert damerau_levenshtein("abc", "abd") == 1
    assert damerau_levenshtein("abc", "acb") == 1  # transposition
    assert damerau_levenshtein("abc", "xyz") >= 3


def test_substitution_kind_keyboard():
    # 'requsts' vs 'requests'? use a same-length keyboard sub.
    assert substitution_kind("wxpress", "express") == "keyboard"  # w<->e adjacent


def test_substitution_kind_homoglyph():
    assert substitution_kind("l0dash", "lodash") == "homoglyph"  # 0<->o


def test_substitution_kind_transposition():
    assert substitution_kind("exrpess", "express") == "transposition"


def test_substitution_kind_identical_is_empty():
    assert substitution_kind("modejs", "modejs") == ""  # identical -> no edit


def test_substitution_kind_multichar_homoglyph():
    assert substitution_kind("rn", "m") == "homoglyph"


def test_strip_npm_scope():
    assert strip_npm_scope("@types/lodash") == "types-lodash"
    assert strip_npm_scope("lodash") == "lodash"


def test_fold_separators():
    assert fold_separators("a_b.c") == "a-b-c"


def test_user_corpus_override(tmp_path):
    (tmp_path / "npm.txt").write_text(
        "# corpus-version: test-1\nmyonlypackage\n", encoding="utf-8"
    )
    c = load_corpus(str(tmp_path))
    assert c.is_known("myonlypackage", "npm")
    assert not c.is_known("express", "npm")  # overridden
    assert c.is_known("requests", "pypi")  # non-overridden falls back to bundled
