"""Per-ecosystem manifest/lockfile/install-script parsers. Depend on core."""

from stowscan.ecosystems.base import Ecosystem
from stowscan.ecosystems.cargo_eco import CargoEcosystem
from stowscan.ecosystems.go_eco import GoEcosystem
from stowscan.ecosystems.npm_eco import NpmEcosystem
from stowscan.ecosystems.pypi_eco import PypiEcosystem
from stowscan.ecosystems.repo_eco import RepoEcosystem

ALL_ECOSYSTEMS: dict[str, type[Ecosystem]] = {
    "npm": NpmEcosystem,
    "pypi": PypiEcosystem,
    "go": GoEcosystem,
    "cargo": CargoEcosystem,
    "repo": RepoEcosystem,
}
