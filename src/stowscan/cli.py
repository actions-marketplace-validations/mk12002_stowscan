"""Stowscan CLI.

Exit codes: 0 = success (no gated findings), 1 = a gate tripped (--fail-on,
--require-complete, or a bad package in `check`), 2 = usage or fatal error.
"""

from __future__ import annotations

import argparse
import difflib
import logging
import os
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import TYPE_CHECKING

import stowscan
from stowscan.archive import ArchiveError, is_archive, scan_archive
from stowscan.core.baseline import apply_baseline, load_baseline, serialize_baseline
from stowscan.core.config import CONFIG_NAME, Config, ConfigError, load_config
from stowscan.core.corpus import ECOSYSTEMS, Corpus, load_corpus
from stowscan.core.engine import scan
from stowscan.core.models import Priority, Report
from stowscan.emitters import (
    cyclonedx_emitter,
    html_emitter,
    json_emitter,
    markdown_emitter,
    sarif_emitter,
    text_emitter,
)

if TYPE_CHECKING:
    from stowscan.ai import Client

_SCANNABLE = (*ECOSYSTEMS, "repo")
_EMITTERS = {
    "json": (json_emitter.emit, "stowscan-report.json"),
    "html": (html_emitter.emit, "stowscan-report.html"),
    "sarif": (sarif_emitter.emit, "stowscan-report.sarif"),
    "markdown": (markdown_emitter.emit, "stowscan-report.md"),
    "cyclonedx": (cyclonedx_emitter.emit, "stowscan-report.cdx.json"),
}
_DEFAULT_OUT = "./stowscan-report"
_FORMATS = ("text", *_EMITTERS, "all")


def _configure_logging(verbose: int, quiet: bool) -> None:
    """Attach a stderr handler to the library's `stowscan` logger.

    The library modules only call `logging.getLogger(__name__)` and log; the
    application decides where those records go. Diagnostics go to **stderr** so
    they never contaminate machine-readable output on stdout. Verbosity:
    default WARNING, `-v` INFO, `-vv` DEBUG; `--quiet` silences all but errors.
    """
    if quiet:
        level = logging.ERROR
    elif verbose >= 2:
        level = logging.DEBUG
    elif verbose == 1:
        level = logging.INFO
    else:
        level = logging.WARNING
    root = logging.getLogger("stowscan")
    root.setLevel(level)
    # Idempotent: don't stack handlers if main() is called more than once.
    if not any(getattr(h, "_stowscan_console", False) for h in root.handlers):
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter("stowscan: %(levelname)s: %(message)s"))
        handler._stowscan_console = True  # type: ignore[attr-defined]
        root.addHandler(handler)


def _formats(value: str) -> list[str]:
    names = [v.strip() for v in value.split(",") if v.strip()]
    for name in names:
        if name not in _FORMATS:
            raise argparse.ArgumentTypeError(f"unknown format '{name}' (choose from {', '.join(_FORMATS)})")
    return ["text", *_EMITTERS] if "all" in names else names


def _add_scan_options(p: argparse.ArgumentParser) -> None:
    def repeatable(group: argparse._ArgumentGroup, flag: str, metavar: str, text: str) -> None:
        group.add_argument(flag, action="append", default=[], metavar=metavar, help=f"{text} (repeatable)")

    out = p.add_argument_group("output")
    out.add_argument(
        "--format",
        type=_formats,
        default=["text"],
        metavar="LIST",
        help=f"comma-separated: {', '.join(_FORMATS)} (default: text, printed here)",
    )
    out.add_argument(
        "--out",
        default=_DEFAULT_OUT,
        metavar="DIR",
        help="folder for every format except text; '-' prints a single format to stdout",
    )
    out.add_argument("--quiet", action="store_true", help="print nothing; rely on files and the exit code")
    out.add_argument(
        "-v",
        "--verbose",
        action="count",
        default=0,
        help="list every package and log scan progress to stderr (-v info, -vv debug)",
    )

    gate = p.add_argument_group("gate")
    gate.add_argument(
        "--fail-on",
        choices=("P0", "P1", "P2", "P3"),
        default=None,
        help="exit 1 if any package is assessed at or above this priority",
    )
    gate.add_argument(
        "--require-complete", action="store_true", help="exit 1 if anything could not be analyzed"
    )
    gate.add_argument(
        "--baseline",
        default=None,
        metavar="PATH",
        help="suppress findings whose fingerprint is listed in this baseline file",
    )

    ai = p.add_argument_group("AI review (optional; sends findings and nearby code to the provider you name)")
    ai.add_argument(
        "--ai",
        default=None,
        metavar="PROVIDER:MODEL",
        help="have a model explain the findings: openai, anthropic, gemini, openrouter, azure, groq, "
        "mistral, deepseek, ollama or custom. The key comes from the environment. Never changes the result",
    )
    ai.add_argument("--ai-preview", action="store_true", help="with --ai: print what would be sent, and send nothing")

    scope = p.add_argument_group("scope")
    scope.add_argument("--config", default=None, metavar="PATH", help=f"read settings from a {CONFIG_NAME} file")
    scope.add_argument(
        "--ecosystems",
        default=None,
        metavar="LIST",
        help=f"comma-separated subset: {','.join(_SCANNABLE)} (default: all)",
    )
    repeatable(scope, "--internal-prefix", "PREFIX", "internal package-name prefix; enables high-confidence dependency-confusion checks")
    repeatable(scope, "--trusted-registry", "HOST", "your private registry or mirror")
    repeatable(scope, "--exclude", "GLOB", "skip files and folders matching this name or path")
    repeatable(scope, "--ignore-rule", "RULE", "drop findings of this rule, or of a family such as R4")
    scope.add_argument(
        "--corpus", default=None, metavar="DIR", help="directory of <ecosystem>.txt corpus overrides"
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="stowscan",
        description=(
            "Is this repository safe to open, install and build? Finds typosquats, "
            "known malware, malicious install scripts, tampered lockfiles and files "
            "that run by themselves. Scans are offline and never execute anything."
        ),
        epilog="Without a command, `stowscan [PATH]` scans PATH or the current folder.",
    )
    parser.add_argument("--version", action="version", version=f"stowscan {stowscan.__version__}")
    sub = parser.add_subparsers(dest="command", metavar="COMMAND")

    p_scan = sub.add_parser("scan", help="scan a project folder, or a package file (.tgz, .whl, .tar.gz, .crate)")
    p_scan.add_argument("path", nargs="?", default=".", help="folder or package file (default: the current folder)")
    _add_scan_options(p_scan)
    p_scan.add_argument(
        "--write-baseline",
        default=None,
        metavar="PATH",
        help="write a baseline suppressing all current findings, then exit 0",
    )
    p_scan.add_argument(
        "--no-installed", action="store_true", help="do not inspect node_modules and virtual environments"
    )
    p_scan.add_argument(
        "--respect-gitignore",
        action="store_true",
        help="skip what the project's .gitignore lists (an untrusted project can use it to hide)",
    )

    p_diff = sub.add_parser("diff", help="report only what a change introduces (for pull requests)")
    p_diff.add_argument("base", help="commit, branch or tag to compare against, such as origin/main")
    p_diff.add_argument("path", nargs="?", default=".", help="project root (default: cwd)")
    p_diff.add_argument("--head", default=None, metavar="REF", help="compare this commit, not the working tree")
    _add_scan_options(p_diff)

    p_check = sub.add_parser("check", help="check package names before installing them")
    p_check.add_argument("ecosystem", choices=ECOSYSTEMS)
    p_check.add_argument("packages", nargs="+", metavar="PACKAGE", help="name, name@version or name==version")
    p_check.add_argument("--strict", action="store_true", help="also exit 1 for packages that are not widely used")
    p_check.add_argument("--internal-prefix", action="append", default=[], metavar="PREFIX")

    p_update = sub.add_parser("update", help="download newer malicious-package data (uses the network)")
    p_update.add_argument(
        "--source",
        choices=("datadog", "osv"),
        default="datadog",
        help="datadog: npm and PyPI, about 2 MB (default). osv: four ecosystems, several hundred MB",
    )
    p_update.add_argument("--ecosystems", default=None, metavar="LIST", help="comma-separated subset")

    p_rules = sub.add_parser("rules", help="rule catalog commands")
    p_rules.add_argument("action", choices=("list",))
    p_explain = sub.add_parser("explain", help="say what a rule means and when it is wrong")
    p_explain.add_argument("rule")

    sub.add_parser("mcp", help="run a Model Context Protocol server for coding agents (stdio)")
    sub.add_parser("version", help="print version")
    return parser


class _UsageError(Exception):
    pass


def _split_ecosystems(value: str | None, allowed: tuple[str, ...]) -> list[str]:
    names = [e.strip() for e in (value or "").split(",") if e.strip()]
    unknown = [e for e in names if e not in allowed]
    if unknown:
        raise _UsageError(f"unknown ecosystem(s): {', '.join(unknown)}")
    return names


def _settings(args: argparse.Namespace) -> Config:
    """Config file plus command line. Lists add up; single values override."""
    from stowscan.core.engine import is_ignored
    from stowscan.rules import rule_catalog

    config = load_config(args.config) if args.config else Config()
    for rule in (*config.ignore_rules, *args.ignore_rule):
        if not any(is_ignored(entry["id"], (rule,)) for entry in rule_catalog()):
            raise _UsageError(f"no such rule: {rule} (see `stowscan rules list`)")
    ecosystems = _split_ecosystems(args.ecosystems or ",".join(config.ecosystems), _SCANNABLE)
    return Config(
        internal_prefixes=(*config.internal_prefixes, *args.internal_prefix),
        trusted_registries=(*config.trusted_registries, *args.trusted_registry),
        ecosystems=tuple(ecosystems),
        exclude=(*config.exclude, *args.exclude),
        ignore_rules=(*config.ignore_rules, *args.ignore_rule),
        fail_on=args.fail_on or config.fail_on,
        baseline=args.baseline or config.baseline,
        corpus=args.corpus or config.corpus,
        require_complete=args.require_complete or config.require_complete,
    )


def _cmd_scan(args: argparse.Namespace) -> int:
    _configure_logging(args.verbose, args.quiet)
    root = Path(args.path)
    if not root.is_dir() and not (args.command == "scan" and is_archive(root)):
        raise _UsageError(f"{root} is not a folder or a package archive (see `stowscan --help`)")
    if args.out == "-" and len(args.format) != 1:
        raise _UsageError("--out - needs exactly one --format")
    reviewer = _reviewer(args)
    config = _settings(args)
    if config.corpus and not Path(config.corpus).is_dir():
        raise _UsageError(f"cannot load corpus: {config.corpus} is not a directory")
    corpus = load_corpus(config.corpus or None, config.internal_prefixes, config.trusted_registries)

    excerpts: dict = {}

    def inspect(found: Report, folder: Path) -> None:
        from stowscan.ai import collect

        excerpts.update(collect(found, folder))

    if args.command == "diff":
        report = _diff(args, root, config, corpus)
    else:
        report = _scan(args, root, config, corpus, inspect if reviewer else None)
    if reviewer and root.is_dir() and not getattr(args, "head", None):
        inspect(report, root)
    if args.command == "scan" and args.write_baseline:
        _replace_file(Path(args.write_baseline), serialize_baseline(report))
        if not args.quiet:
            print(f"wrote baseline suppressing {len(report.findings)} finding(s) to {args.write_baseline}")
        return 0

    if config.baseline:
        apply_baseline(report, load_baseline(config.baseline))
    if not args.config and (root / CONFIG_NAME).is_file():
        report.warnings.append(
            f"{CONFIG_NAME} found but not applied; pass --config to use it, if you trust this project"
        )
    if reviewer:
        from stowscan import ai

        if args.ai_preview:
            sys.stdout.write(ai.preview(report, excerpts, reviewer))
            return 0
        try:
            report.ai_review = ai.review(report, excerpts, reviewer)
        except ai.AiError as exc:
            report.warnings.append(f"AI review failed: {exc}")
    _write(report, args)
    return _gate(report, config, args.quiet)


def _reviewer(args: argparse.Namespace) -> Client | None:
    """Checked before the scan, so that a missing key does not cost a long wait."""
    if not args.ai:
        if args.ai_preview:
            raise _UsageError("--ai-preview needs --ai PROVIDER:MODEL")
        return None
    from stowscan.ai import AiError, connect

    try:
        return connect(args.ai, preview=args.ai_preview)
    except AiError as exc:
        raise _UsageError(str(exc)) from exc


def _scan(
    args: argparse.Namespace,
    root: Path,
    config: Config,
    corpus: Corpus,
    inspect: Callable[[Report, Path], None] | None = None,
) -> Report:
    if root.is_file():
        options = {"exclude": config.exclude, "ignore_rules": config.ignore_rules}
        try:
            return scan_archive(root, corpus, list(config.ecosystems) or None, inspect, **options)
        except ArchiveError as exc:
            raise _UsageError(f"{root}: {exc}") from exc
    return scan(
        root,
        corpus,
        list(config.ecosystems) or None,
        exclude=config.exclude,
        ignore_rules=config.ignore_rules,
        respect_gitignore=args.respect_gitignore,
        scan_installed=not args.no_installed,
    )


def _diff(args: argparse.Namespace, root: Path, config: Config, corpus: Corpus) -> Report:
    from stowscan.diff import DiffError, diff_commits

    try:
        return diff_commits(
            root,
            args.base,
            args.head,
            corpus,
            ecosystems=list(config.ecosystems) or None,
            exclude=config.exclude,
            ignore_rules=config.ignore_rules,
        )
    except DiffError as exc:
        raise _UsageError(str(exc)) from exc


def _write(report: Report, args: argparse.Namespace) -> None:
    if args.out == "-" and args.format != ["text"]:
        sys.stdout.write(_EMITTERS[args.format[0]][0](report))
        return
    written = []
    for fmt in args.format:
        if fmt == "text":
            continue
        out_dir = Path(args.out)
        if out_dir.is_symlink() and args.out == _DEFAULT_OUT:
            raise _UsageError(f"{out_dir} is a symbolic link; pass --out to say where reports go")
        out_dir.mkdir(parents=True, exist_ok=True)
        emit, filename = _EMITTERS[fmt]
        _replace_file(out_dir / filename, emit(report))
        written.append(out_dir / filename)
    if args.quiet:
        return
    color = sys.stdout.isatty() and "NO_COLOR" not in os.environ
    sys.stdout.write(text_emitter.emit(report, color=color, verbose=args.verbose > 0))
    for path in written:
        print(f"wrote {path}")


def _replace_file(path: Path, text: str) -> None:
    """Replace `path` instead of writing through it.

    Reports often go inside the scanned project, which could hold a link with the
    report's name that points at one of the user's own files.
    """
    handle, name = tempfile.mkstemp(dir=path.parent, prefix=".stowscan-")
    temporary = Path(name)
    try:
        with open(handle, "w", encoding="utf-8", newline="\n") as out:
            out.write(text)
        temporary.chmod(0o644)  # mkstemp makes it private; CI steps must read it
        temporary.replace(path)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise


def _gate(report: Report, config: Config, quiet: bool) -> int:
    failures = []
    if config.fail_on:
        gated = report.findings_at_or_above(Priority[config.fail_on])
        if gated:
            failures.append(f"{gated} package(s) at or above {config.fail_on}")
    if config.require_complete and report.coverage != "complete":
        failures.append(f"coverage is {report.coverage}")
    if failures and not quiet:
        sys.stdout.flush()  # keep the verdict after the report in CI logs
        print(f"FAIL: {'; '.join(failures)}", file=sys.stderr)
    return 1 if failures else 0


def _cmd_check(args: argparse.Namespace) -> int:
    from stowscan import check
    from stowscan.core.intel import load_intel

    corpus, intel = load_corpus(internal_prefixes=tuple(args.internal_prefix)), load_intel()
    bad = {check.MALICIOUS, check.SUSPICIOUS} | ({check.UNKNOWN} if args.strict else set())
    failed = False
    for spec in args.packages:
        verdict = check.check_package(spec, args.ecosystem, corpus, intel)
        failed = failed or verdict.status in bad
        print(f"{verdict.status:11} {text_emitter.clean(spec)}: {text_emitter.clean(verdict.detail)}")
    return 1 if failed else 0


def _cmd_update(args: argparse.Namespace) -> int:
    from stowscan.core.intel import user_data_dir
    from stowscan.update import UpdateError, update

    try:
        update(args.source, tuple(_split_ecosystems(args.ecosystems, ECOSYSTEMS)))
    except UpdateError as exc:
        raise _UsageError(str(exc)) from exc
    print(f"saved to {user_data_dir()}")
    return 0


def _cmd_rules(rule: str | None = None) -> int:
    from stowscan.rules import rule_catalog

    entries = rule_catalog()
    if rule:
        wanted = rule.upper()
        entries = [e for e in entries if e["id"] == wanted or e["id"].startswith(f"{wanted}-")]
        if not entries:
            raise _UsageError(f"no such rule: {rule} (see `stowscan rules list`)")
    else:
        print("Stowscan rule catalog\n")
    for entry in entries:
        print(f"{entry['id']:12s} {entry['name']}")
        print(f"{'':12s} {entry['description']}")
        print(f"{'':12s} False positives: {entry['fp_note']}\n")
    return 0


def _cmd_mcp() -> int:
    from stowscan.mcp_server import serve

    return serve()


_COMMANDS = frozenset({"scan", "diff", "check", "update", "rules", "explain", "mcp", "version"})


def _with_default_command(argv: list[str]) -> list[str]:
    """`stowscan`, `stowscan PATH` and `stowscan --fail-on P1` all mean `scan`."""
    if argv and (argv[0] in _COMMANDS or argv[0] in ("-h", "--help", "--version")):
        return argv
    return ["scan", *argv]


def _mistyped_command(argv: list[str]) -> str:
    """The command `stowscan chekc npm foo` was meant to be, or ''."""
    if not argv or argv[0].startswith("-") or argv[0] in _COMMANDS or os.path.lexists(argv[0]):
        return ""
    close = difflib.get_close_matches(argv[0], sorted(_COMMANDS), n=1)
    return close[0] if close else ""


def main(argv: list[str] | None = None) -> int:
    # On Windows, pipes and files default to a legacy code page. Reports and MCP
    # messages are UTF-8 everywhere, and no package name may crash the output.
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure and not stream.isatty():
            reconfigure(encoding="utf-8", errors="replace")
        elif reconfigure:
            reconfigure(errors="replace")
    argv = sys.argv[1:] if argv is None else argv
    if meant := _mistyped_command(argv):
        name = text_emitter.clean(argv[0])
        print(f"error: '{name}' is not a command, folder or file. Did you mean '{meant}'?", file=sys.stderr)
        return 2
    parser = _build_parser()
    args = parser.parse_args(_with_default_command(argv))
    commands = {
        "scan": lambda: _cmd_scan(args),
        "diff": lambda: _cmd_scan(args),
        "check": lambda: _cmd_check(args),
        "update": lambda: _cmd_update(args),
        "rules": _cmd_rules,
        "explain": lambda: _cmd_rules(args.rule),
        "mcp": _cmd_mcp,
        "version": lambda: print(f"stowscan {stowscan.__version__}") or 0,
    }
    try:
        return commands[args.command]()
    except (_UsageError, ConfigError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
