"""Which releases a declared range can install."""

from __future__ import annotations

import pytest

from stowscan.core.versions import allows


@pytest.mark.parametrize(
    ("ecosystem", "spec", "yes", "no"),
    [
        ("npm", "^1.2.3", ["1.2.3", "1.9.0"], ["1.2.2", "2.0.0"]),
        ("npm", "^0.2.3", ["0.2.9"], ["0.3.0"]),
        ("npm", "^0.0.3", ["0.0.3"], ["0.0.4"]),
        ("npm", "~1.2.3", ["1.2.9"], ["1.3.0"]),
        ("npm", "1.2.3", ["1.2.3"], ["1.2.4"]),
        ("npm", "1.2", ["1.2.9"], ["1.3.0"]),
        ("npm", "1.x", ["1.9.9"], ["2.0.0"]),
        ("npm", ">=1 <2", ["1.5.0"], ["2.0.0", "0.9.0"]),
        ("npm", ">1.0.0 <=1.2.0", ["1.2.0"], ["1.0.0", "1.2.1"]),
        ("npm", "1.0.0 - 2.0.0", ["1.5.0"], ["2.0.1"]),
        ("npm", "^1.0.0 || ^3.0.0", ["1.1.0", "3.1.0"], ["2.0.0"]),
        ("npm", "v1.2.3", ["1.2.3", "v1.2.3"], ["1.2.4"]),
        ("npm", "*", ["9.9.9"], []),
        ("npm", "latest", ["9.9.9"], []),
        ("npm", "", ["9.9.9"], []),
        ("npm", "next", [], ["1.0.0"]),
        ("pypi", "==1.2", ["1.2.0"], ["1.2.1"]),
        ("pypi", "==1.2.*", ["1.2.7"], ["1.3"]),
        ("pypi", "===1.2.3", ["1.2.3"], ["1.2.4"]),
        ("pypi", "~=1.4.2", ["1.4.9"], ["1.5.0", "1.4.1"]),
        ("pypi", ">=1.0,!=1.5.*,<2", ["1.4"], ["1.5.1", "2.0"]),
        ("cargo", "1.2", ["1.9.0"], ["1.1.0", "2.0.0"]),
        ("cargo", "=1.2.3", ["1.2.3"], ["1.2.4"]),
        ("cargo", "1.2.*", ["1.2.9"], ["1.3.0"]),
        ("go", "v1.2.3", ["v1.2.3"], ["v1.2.4"]),
    ],
)
def test_ranges(ecosystem, spec, yes, no):
    assert [v for v in yes if not allows(spec, v, ecosystem)] == []
    assert [v for v in no if allows(spec, v, ecosystem)] == []


def test_hostile_input_is_bounded():
    assert not allows("9" * 100_000, "1.0.0", "npm")
    assert not allows("^1.0.0", "9" * 100_000, "npm")
    assert not allows("^1.0.0", "", "npm")
