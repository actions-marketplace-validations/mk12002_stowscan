"""Settings from a stowscan.toml file.

A config file can silence findings, and a scanned project is untrusted, so a
stowscan.toml found inside one is never applied by itself: the caller has to
pass --config. The CLI points out a file it saw and did not use.
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, replace
from pathlib import Path

CONFIG_NAME = "stowscan.toml"


class ConfigError(ValueError):
    """The config file is missing, malformed, or has an unknown key."""


@dataclass(frozen=True)
class Config:
    internal_prefixes: tuple[str, ...] = ()
    trusted_registries: tuple[str, ...] = ()
    ecosystems: tuple[str, ...] = ()
    exclude: tuple[str, ...] = ()
    ignore_rules: tuple[str, ...] = ()
    fail_on: str = ""
    baseline: str = ""
    corpus: str = ""
    require_complete: bool = False


def load_config(path: str | Path) -> Config:
    p = Path(path)
    try:
        data = tomllib.loads(p.read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"cannot read {p}: {exc.strerror or exc}") from exc
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ConfigError(f"{p} is not valid TOML: {exc}") from exc

    config = Config()
    for key, value in data.items():
        name = key.replace("-", "_")
        if name not in Config.__dataclass_fields__:
            known = ", ".join(f.replace("_", "-") for f in Config.__dataclass_fields__)
            raise ConfigError(f"{p}: unknown setting '{key}' (known settings: {known})")
        default = getattr(config, name)
        if isinstance(default, tuple):
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                raise ConfigError(f"{p}: '{key}' must be a list of strings")
            value = tuple(value)
        elif not isinstance(value, type(default)):
            raise ConfigError(f"{p}: '{key}' must be a {type(default).__name__}")
        elif name in ("baseline", "corpus") and value:
            value = str(p.parent / value)  # relative to the config file
        config = replace(config, **{name: value})
    if config.fail_on and config.fail_on not in ("P0", "P1", "P2", "P3"):
        raise ConfigError(f"{p}: 'fail-on' must be P0, P1, P2 or P3")
    return config
