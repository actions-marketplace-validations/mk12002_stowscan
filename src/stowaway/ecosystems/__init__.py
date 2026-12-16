"""Per-ecosystem manifest/lockfile/install-script parsers. Depend on core."""

from stowaway.ecosystems.base import Ecosystem
from stowaway.ecosystems.cargo_eco import CargoEcosystem
from stowaway.ecosystems.go_eco import GoEcosystem
from stowaway.ecosystems.npm_eco import NpmEcosystem
from stowaway.ecosystems.pypi_eco import PypiEcosystem
from stowaway.ecosystems.repo_eco import RepoEcosystem

ALL_ECOSYSTEMS: dict[str, type[Ecosystem]] = {
    "npm": NpmEcosystem,
    "pypi": PypiEcosystem,
    "go": GoEcosystem,
    "cargo": CargoEcosystem,
    "repo": RepoEcosystem,
}
