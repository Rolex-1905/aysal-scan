"""Aysal-Scan command line interface.

Exit codes
----------
0  scan completed; nothing at or above ``--fail-on`` (default HIGH) was found
1  scan completed and found secrets at or above ``--fail-on``
2  the scan could NOT be performed (bad path, not a git repo, invalid option, clone failure...)

A scan that cannot run never reports "clean": it exits 2.

Output streams
--------------
Reports go to stdout. Progress and status messages go to stderr, so
``aysal-scan scan . --report json > out.json`` always produces valid JSON.
"""
from __future__ import annotations

import json as _json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional, NoReturn

import typer
from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table
from rich.progress import BarColumn, Progress, SpinnerColumn, TextColumn, TimeElapsedColumn

from aysal_scan import __version__
from aysal_scan.scanner.archives import is_archive_name
from aysal_scan.blast_radius import configure_verification, needs_network, run_blast_radius_concurrent
from aysal_scan.baseline import BaselineError, apply_baseline, load_baseline, write_baseline
from aysal_scan.compliance import apply_compliance
from aysal_scan.config import ConfigError, compile_rules, find_config, load_config
from aysal_scan.models import Finding, ScanReport, Severity
from aysal_scan.reporter.html_report import generate_html_report
from aysal_scan.reporter.json_report import write_json_report
from aysal_scan.reporter.markdown_report import write_markdown_report
from aysal_scan.reporter.sarif_report import FINGERPRINT_KEY, generate_sarif_report
from aysal_scan.reporter.terminal import print_report
from aysal_scan.scanner.deduplicator import deduplicate
from aysal_scan.scanner.file_scanner import (
    DEFAULT_MAX_FILE_SIZE,
    configure_ignore,
    ignore_warnings,
    scan_archive_ex,
    scan_directory_ex,
    scan_file,
)
from aysal_scan.fixer import (
    DEFAULT_REPLACEMENT, apply_plan, build_plan, is_inside, needles_for, next_steps, unsafe_files,
    write_replacements,
)
from aysal_scan.scanner.git_utils import GitScanError, scan_commits_ex, scan_staged
from aysal_scan.safe_output import install as _make_streams_safe
from aysal_scan.scanner.patterns import register_custom_patterns
from aysal_scan.scoring import apply_scores, confidence_rank

EXIT_FINDINGS = 1
EXIT_ERROR = 2
VALID_FORMATS = ("terminal", "json", "html", "sarif", "markdown")

app = typer.Typer(
    name="aysal-scan",
    help="Find leaked secrets in git repositories and measure what each one can access.",
    add_completion=False,
    no_args_is_help=True,
)

console = Console()
status = Console(stderr=True)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _fail(message: str) -> NoReturn:
    status.print(f"[bold red]Error:[/bold red] {escape(message)}")
    raise typer.Exit(EXIT_ERROR)


def _parse_severity(value: str, option: str) -> Severity:
    try:
        return Severity.parse(value)
    except ValueError as exc:
        _fail(f"{option}: {exc}")


def _parse_fail_on(value: str) -> Optional[Severity]:
    if value.strip().upper() == "NONE":
        return None
    return _parse_severity(value, "--fail-on")


def _filter_by_min_severity(findings: list[Finding], min_severity: str) -> list[Finding]:
    cutoff = Severity.parse(min_severity)
    return [f for f in findings if f.severity.at_least(cutoff)]


def _load_sarif_fingerprints(sarif_path: Optional[str]) -> set[str]:
    """Read fingerprints from a previous SARIF file for baseline comparison."""
    if not sarif_path:
        return set()
    try:
        data = _json.loads(Path(sarif_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        _fail(f"--sarif-baseline: cannot read {sarif_path}: {exc}")
    fps: set[str] = set()
    for run in data.get("runs", []):
        for result in run.get("results", []):
            fp = result.get("fingerprints", {}).get(FINGERPRINT_KEY)
            if fp:
                fps.add(fp)
    return fps


def _is_git_url(path: str) -> bool:
    return path.startswith(("https://", "http://", "ssh://", "git://", "git@"))


def _redact_url(url: str) -> str:
    return re.sub(r"(://)[^/@\s]+@", r"\1***@", url)


def _rmtree(path: Path) -> None:
    """Delete a directory tree, including read-only files (git objects on Windows)."""
    def onerror(func, p, _exc):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=onerror)


def _resolve_target(path: str, full_history: bool = False) -> tuple[Path, bool]:
    """Return ``(local_path, is_temporary_clone)``. Remote URLs are cloned; local paths must exist."""
    if _is_git_url(path):
        shown = escape(_redact_url(path))
        tmp = tempfile.mkdtemp(prefix="aysal-scan-")
        status.print(f"[cyan]Cloning[/cyan] {shown}")
        depth_args = [] if full_history else ["--depth=100"]
        env = {**os.environ, "GIT_TERMINAL_PROMPT": "0"}  # never hang waiting for a password
        try:
            result = subprocess.run(
                ["git", "-c", "protocol.ext.allow=never", "clone", *depth_args, "--", path, tmp],
                capture_output=True, text=True, env=env, timeout=600,
            )
        except subprocess.TimeoutExpired:
            _rmtree(Path(tmp))
            _fail("git clone timed out after 10 minutes")
        except FileNotFoundError:
            _rmtree(Path(tmp))
            _fail("The 'git' executable was not found on PATH")
        if result.returncode != 0:
            _rmtree(Path(tmp))
            _fail(f"Clone failed: {_redact_url(result.stderr.strip())}")
        status.print(f"[green]Cloned[/green] to {escape(tmp)}")
        return Path(tmp), True

    local = Path(path).resolve()
    if not local.exists():
        _fail(f"Path does not exist: {path}")
    return local, False


@dataclass
class ScanOptions:
    mode: str = "directory"            # directory | staged | commits | full_history
    commits: Optional[int] = None
    no_blast_radius: bool = False
    fmt: str = "terminal"
    output: Optional[str] = None
    output_json: Optional[str] = None
    output_sarif: Optional[str] = None
    output_markdown: Optional[str] = None
    min_severity: str = "HIGH"
    fail_on: str = "HIGH"
    no_fail: bool = False
    allow_list: str = ""
    sarif_baseline: Optional[str] = None
    verbose: bool = False
    max_file_size: int = DEFAULT_MAX_FILE_SIZE
    max_history_seconds: Optional[float] = None
    include_unreachable: bool = False
    min_confidence: str = "low"
    since: Optional[str] = None
    archives: bool = False
    jobs: int = 0                       # 0 = automatic
    baseline: Optional[str] = None
    write_baseline: Optional[str] = None
    prune_baseline: bool = False


# ---------------------------------------------------------------------------
# The scan pipeline
# ---------------------------------------------------------------------------

def _run_scan(target: Path, opts: ScanOptions) -> None:
    findings: list[Finding] = []
    raw_values: dict[str, str] = {}
    files_scanned = 0
    files_skipped = 0
    commits_scanned = 0
    warnings: list[str] = []

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(bar_width=20),
        TimeElapsedColumn(),
        console=status,
        transient=True,
    ) as progress:
        task = progress.add_task("", total=None)

        if opts.mode == "staged":
            progress.update(task, description="[cyan]Scanning staged changes")
            findings, raw_values, files_scanned = scan_staged(target)

        elif opts.mode in ("commits", "full_history", "since"):
            progress.update(task, description="[cyan]Scanning git history (this can take a while)")
            try:
                history = scan_commits_ex(
                    target,
                    n_commits=opts.commits if opts.mode == "commits" else None,
                    all_refs=opts.mode == "full_history",
                    max_seconds=opts.max_history_seconds,
                    include_unreachable=opts.include_unreachable,
                    since=opts.since if opts.mode == "since" else None,
                )
            except ValueError as exc:
                _fail(str(exc))
            findings, raw_values = history.findings, history.raw_values
            files_scanned, commits_scanned = history.files_changed, history.commits_scanned
            warnings.extend(history.warnings)
            if history.partial_history and opts.mode == "commits":
                warnings.append(
                    f"Only the last {commits_scanned} commit(s) were scanned; older history was "
                    "not checked. Use --full-history to scan everything."
                )

        elif target.is_file() and is_archive_name(target.name):
            progress.update(task, description="[cyan]Scanning archive")
            findings, raw_values, files_scanned, notes = scan_archive_ex(target)
            if files_scanned == 0 and any("could not be read" in n for n in notes):
                _fail("Nothing could be read from " + target.name + ": " + " ".join(notes))
            warnings.extend(notes)

        elif target.is_file():
            progress.update(task, description="[cyan]Scanning file")
            findings, raw_values = scan_file(target, opts.max_file_size)
            files_scanned = 1

        else:
            progress.update(task, description="[cyan]Scanning files")
            findings, raw_values, stats = scan_directory_ex(
                target, opts.max_file_size, jobs=opts.jobs, scan_archives=opts.archives)
            files_scanned, files_skipped = stats.files_scanned, stats.files_skipped
            warnings.extend(stats.warnings())

        warnings.extend(ignore_warnings())
        findings = deduplicate(findings)

        suppressed = {x.strip() for x in opts.allow_list.split(",") if x.strip()}
        if suppressed:
            findings = [f for f in findings if f.id not in suppressed]

        baseline_entries = {}
        baselined = 0
        if opts.baseline or opts.write_baseline:
            baseline_path = Path(opts.baseline or opts.write_baseline or "")
            try:
                if baseline_path.exists() or opts.baseline:
                    baseline_entries = load_baseline(baseline_path)
            except BaselineError as exc:
                _fail(str(exc))
        present_ids = {f.id for f in findings}
        if opts.baseline:
            findings, base_result = apply_baseline(findings, baseline_entries)
            baselined = base_result.suppressed
            warnings.extend(base_result.warnings())

        if not opts.no_blast_radius and findings:
            network = sum(1 for f in findings if needs_network(f))
            if network:
                status.print(
                    f"[dim]Verifying {network} credential(s) with their providers "
                    "(read-only API calls using the found credentials; the call may appear in the "
                    "owner's audit log). Use --no-blast-radius to skip.[/dim]"
                )
            progress.update(task, description="[cyan]Checking blast radius", total=len(findings), completed=0)
            findings = run_blast_radius_concurrent(
                findings, raw_values,
                on_progress=lambda done, total: progress.update(task, completed=done, total=total),
            )

        findings = apply_compliance(apply_scores(findings))

    cutoff_conf = confidence_rank(opts.min_confidence)
    if cutoff_conf > 0:
        kept = [f for f in findings if confidence_rank(f.confidence) >= cutoff_conf]
        if len(kept) != len(findings):
            warnings.append(
                f"{len(findings) - len(kept)} finding(s) below --min-confidence {opts.min_confidence} "
                "were left out of the results and do not affect the exit code"
            )
        findings = kept

    findings.sort(key=lambda f: (f.severity.rank, -(f.risk_score or 0), f.file_path, f.line_number or 0))

    # Totals and pass/fail reflect EVERYTHING found; --min-severity only limits what is displayed.
    totals = {sev: sum(1 for f in findings if f.severity == sev) for sev in Severity}
    fail_on = _parse_fail_on(opts.fail_on)
    passed = True if fail_on is None else not any(f.severity.at_least(fail_on) for f in findings)

    shown = _filter_by_min_severity(findings, opts.min_severity)
    report = ScanReport(
        tool_version=__version__,
        scan_target=str(target),
        scan_root=str(target if target.is_dir() else target.parent),
        scan_time=datetime.now(timezone.utc).isoformat(),
        files_scanned=files_scanned,
        files_skipped=files_skipped,
        commits_scanned=commits_scanned,
        findings=shown,
        total_critical=totals[Severity.CRITICAL],
        total_high=totals[Severity.HIGH],
        total_medium=totals[Severity.MEDIUM],
        total_low=totals[Severity.LOW],
        total_info=totals[Severity.INFO],
        passed=passed,
        baselined=baselined,
        warnings=warnings,
    )

    _write_outputs(report, opts)

    if opts.write_baseline:
        total, new = write_baseline(
            Path(opts.write_baseline), findings, existing=baseline_entries,
            root=target if target.is_dir() else target.parent, prune=opts.prune_baseline,
            present_ids=present_ids,
        )
        status.print(
            f"[green]Baseline written:[/green] {escape(opts.write_baseline)} "
            f"({total} entries, {new} new). Review it, add notes/expiry dates, and commit it."
        )
        return  # writing a baseline means "accept what was just reported"

    if not passed and not opts.no_fail:
        raise typer.Exit(EXIT_FINDINGS)


def _write_outputs(report: ScanReport, opts: ScanOptions) -> None:
    fmt, out = opts.fmt, opts.output
    baseline = _load_sarif_fingerprints(opts.sarif_baseline)

    if fmt == "json":
        text = write_json_report(report, Path(out) if out else None)
        if out:
            status.print(f"[green]JSON report saved:[/green] {escape(out)}")
        else:
            print(text)
    elif fmt == "html":
        path = Path(out or "aysal-scan-report.html")
        generate_html_report(report, path)
        status.print(f"[green]HTML report saved:[/green] {escape(str(path))}")
    elif fmt == "sarif":
        if out:
            generate_sarif_report(report, Path(out), baseline)
            status.print(f"[green]SARIF report saved:[/green] {escape(out)}")
        else:
            from aysal_scan.reporter.sarif_report import build_sarif
            print(_json.dumps(build_sarif(report, baseline), indent=2))
    elif fmt == "markdown":
        if out:
            write_markdown_report(report, Path(out))
            status.print(f"[green]Markdown report saved:[/green] {escape(out)}")
        else:
            from aysal_scan.reporter.markdown_report import render_markdown
            print(render_markdown(report))
    else:
        print_report(report, verbose=opts.verbose)

    # Additional files alongside the primary output
    if opts.output_json and fmt != "json":
        write_json_report(report, Path(opts.output_json))
        status.print(f"[green]JSON report saved:[/green] {escape(opts.output_json)}")
    if opts.output_sarif and fmt != "sarif":
        generate_sarif_report(report, Path(opts.output_sarif), baseline)
        status.print(f"[green]SARIF report saved:[/green] {escape(opts.output_sarif)}")
    if opts.output_markdown and fmt != "markdown":
        write_markdown_report(report, Path(opts.output_markdown))
        status.print(f"[green]Markdown report saved:[/green] {escape(opts.output_markdown)}")


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def _from_cli_or_config(ctx: typer.Context, name: str, value, cfg: dict, cfg_key: Optional[str] = None):
    """CLI flag > config file > built-in default."""
    source = ctx.get_parameter_source(name)
    explicitly_set = source is not None and source.name != "DEFAULT"
    key = cfg_key or name
    if not explicitly_set and key in cfg:
        return cfg[key]
    return value


@app.command()
def scan(
    ctx: typer.Context,
    path: str = typer.Argument(".", help="Path, file, or git URL (https://, ssh://, git@) to scan"),
    staged: bool = typer.Option(False, "--staged", help="Scan only the lines being added in staged changes"),
    commits: Optional[int] = typer.Option(None, "--commits", help="Scan the last N commits of the current branch"),
    full_history: bool = typer.Option(False, "--full-history", help="Scan every commit on every branch/tag"),
    min_confidence: str = typer.Option(
        "low", "--min-confidence", metavar="LEVEL",
        help="Leave out findings we are less sure are real credentials: low (show all, default) | medium | high",
    ),
    since: Optional[str] = typer.Option(
        None, "--since", metavar="REF",
        help="Scan only commits after REF up to HEAD (e.g. --since origin/main for a pull request); fast CI scans",
    ),
    archives: bool = typer.Option(
        False, "--archives",
        help="Also look inside zip/jar/whl/tar archives found in the tree (read in memory, size-limited)",
    ),
    include_unreachable: bool = typer.Option(
        False, "--include-unreachable",
        help="With --full-history: also scan commits no branch reaches (deleted branches, force-pushes, reflog); slower",
    ),
    no_blast_radius: bool = typer.Option(
        False, "--no-blast-radius", envvar="AYSAL_SCAN_NO_VERIFY",
        help="Do not verify credentials with their providers (offline mode)",
    ),
    verify_slack_webhooks: bool = typer.Option(
        False, "--verify-slack-webhooks", envvar="AYSAL_SCAN_VERIFY_SLACK_WEBHOOKS",
        help="Also check found Slack webhook URLs by POSTing an empty message (a write-type request; off by default)",
    ),
    format: str = typer.Option("terminal", "--report", help="Report format: terminal | json | html | sarif | markdown"),
    output: Optional[str] = typer.Option(None, "--output", "-o", help="Write the report to this file"),
    output_json: Optional[str] = typer.Option(None, "--output-json", help="Also save a JSON report to this path"),
    output_sarif: Optional[str] = typer.Option(None, "--output-sarif", help="Also save a SARIF report to this path"),
    output_markdown: Optional[str] = typer.Option(None, "--output-markdown", help="Also save a Markdown report to this path"),
    min_severity: str = typer.Option("HIGH", "--min-severity", help="Lowest severity to DISPLAY: CRITICAL|HIGH|MEDIUM|LOW|INFO"),
    fail_on: str = typer.Option("HIGH", "--fail-on", help="Exit 1 if any finding is at/above this severity (or NONE)"),
    no_fail: bool = typer.Option(False, "--no-fail", help="Always exit 0 when the scan itself succeeds"),
    allow_list: str = typer.Option("", "--allow-list", help="Comma-separated finding IDs to suppress"),
    sarif_baseline: Optional[str] = typer.Option(None, "--sarif-baseline", help="Previous SARIF file: known findings become 'unchanged'"),
    verbose: bool = typer.Option(False, "--verbose", "-V", help="Show scoring factors and raw check details"),
    config: Optional[str] = typer.Option(None, "--config", help="Path to aysal-scan.toml (default: ./aysal-scan.toml)"),
    ignore_file: Optional[str] = typer.Option(None, "--ignore-file", help="Use this ignore file instead of the repo's AysalScanignore"),
    no_ignore_file: bool = typer.Option(False, "--no-ignore-file", help="Ignore any AysalScanignore in the scanned tree (use for UNTRUSTED repos)"),
    max_file_size: float = typer.Option(5.0, "--max-file-size", help="Skip files larger than this many MB"),
    max_time: Optional[float] = typer.Option(None, "--max-time", help="Stop a history scan after this many seconds"),
    baseline: Optional[str] = typer.Option(None, "--baseline", help="Baseline file of accepted findings; only NEW findings alert"),
    write_baseline: Optional[str] = typer.Option(None, "--write-baseline", help="Write/merge ALL findings (whatever --min-severity shows) into this baseline file and exit 0"),
    prune_baseline: bool = typer.Option(False, "--prune-baseline", help="With --write-baseline: drop entries that no longer match anything"),
    jobs: int = typer.Option(0, "--jobs", "-j", help="Worker processes for large directory scans (0 = automatic, 1 = single process)"),
) -> None:
    """Scan a path, file, or git URL for leaked secrets."""
    # ---- configuration -------------------------------------------------
    cfg: dict = {}
    cfg_path = Path(config) if config else find_config()
    try:
        if cfg_path:
            cfg = load_config(cfg_path)
        register_custom_patterns(compile_rules(cfg.get("rules", [])))
    except ConfigError as exc:
        _fail(str(exc))

    min_severity = _from_cli_or_config(ctx, "min_severity", min_severity, cfg)
    fail_on = _from_cli_or_config(ctx, "fail_on", fail_on, cfg)
    no_blast_radius = _from_cli_or_config(ctx, "no_blast_radius", no_blast_radius, cfg)
    max_file_size = _from_cli_or_config(ctx, "max_file_size", max_file_size, cfg, "max_file_size_mb")
    baseline = _from_cli_or_config(ctx, "baseline", baseline, cfg)
    cfg_allow = ",".join(str(x) for x in cfg.get("allow_list", []))
    allow_list = ",".join(x for x in (allow_list, cfg_allow) if x)

    # ---- validation (fail loudly, never silently fall back) -------------
    if format not in VALID_FORMATS:
        _fail(f"--report: invalid value {format!r}. Choose one of: {', '.join(VALID_FORMATS)}")
    _parse_severity(min_severity, "--min-severity")
    _parse_fail_on(fail_on)
    if sum([staged, full_history, commits is not None, since is not None]) > 1:
        _fail("Choose only one of --staged, --commits, --since and --full-history")
    if min_confidence.lower() not in ("low", "medium", "high"):
        _fail("--min-confidence must be low, medium or high")
    if include_unreachable and not full_history:
        _fail("--include-unreachable needs --full-history")
    if commits is not None and commits < 1:
        _fail("--commits must be 1 or greater")
    if staged and _is_git_url(path):
        _fail("--staged needs a local repository, not a URL")
    if max_file_size <= 0:
        _fail("--max-file-size must be greater than 0")
    if jobs < 0:
        _fail("--jobs must be 0 (automatic) or greater")
    if prune_baseline and not write_baseline:
        _fail("--prune-baseline needs --write-baseline")
    if ignore_file and not Path(ignore_file).is_file():
        _fail(f"--ignore-file: file not found: {ignore_file}")

    configure_ignore(Path(ignore_file) if ignore_file else None, no_ignore_file)
    configure_verification(slack_webhooks=verify_slack_webhooks)

    mode = (
        "staged" if staged
        else "since" if since is not None
        else "full_history" if full_history
        else "commits" if commits is not None
        else "directory"
    )
    opts = ScanOptions(
        mode=mode, commits=commits, no_blast_radius=no_blast_radius, fmt=format, output=output,
        output_json=output_json, output_sarif=output_sarif, output_markdown=output_markdown,
        min_severity=min_severity, fail_on=fail_on, no_fail=no_fail, allow_list=allow_list,
        sarif_baseline=sarif_baseline, verbose=verbose,
        max_file_size=int(max_file_size * 1024 * 1024), max_history_seconds=max_time, jobs=jobs,
        include_unreachable=include_unreachable, since=since, archives=archives,
        min_confidence=min_confidence.lower(),
        baseline=baseline, write_baseline=write_baseline, prune_baseline=prune_baseline,
    )

    target, is_temp = _resolve_target(path, full_history=full_history)
    try:
        _run_scan(target, opts)
    except GitScanError as exc:
        _fail(str(exc))
    finally:
        if is_temp:
            _rmtree(target)


# ---------------------------------------------------------------------------
# Git hook management
# ---------------------------------------------------------------------------

HOOK_MARKER = "# Installed by aysal-scan install-hook"
HOOK_SCRIPT = f"""#!/bin/sh
{HOOK_MARKER}
# Scans only the lines being added (offline, no credential verification).
# Bypass once with: git commit --no-verify
if ! command -v aysal-scan >/dev/null 2>&1; then
  echo "aysal-scan is not installed or not on PATH; commit blocked. Install it, or use --no-verify." >&2
  exit 1
fi
exec aysal-scan scan --staged --no-blast-radius --fail-on HIGH
"""


def _hook_path(repo: Path) -> Path:
    """Path of the pre-commit hook, honouring core.hooksPath and worktrees."""
    try:
        result = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "--git-path", "hooks"],
            capture_output=True, text=True, timeout=30,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        _fail("The 'git' executable was not found or did not respond")
    if result.returncode != 0:
        _fail(f"Not a git repository: {repo}")
    hooks = Path(result.stdout.strip())
    if not hooks.is_absolute():
        hooks = (repo / hooks).resolve()
    return hooks / "pre-commit"


@app.command()
def fix(
    path: str = typer.Argument(".", help="Local directory to clean"),
    apply: bool = typer.Option(False, "--apply", help="Actually modify files (default is a dry run)"),
    replacement: str = typer.Option(DEFAULT_REPLACEMENT, "--replacement", help="Text that replaces each secret"),
    min_severity: str = typer.Option("HIGH", "--min-severity", help="Lowest severity to fix"),
    include_history: bool = typer.Option(False, "--include-history", help="Also collect secrets that only exist in git history"),
    write_replacements_to: Optional[str] = typer.Option(None, "--write-replacements", help="Write a git-filter-repo replacements file here (CONTAINS SECRETS; must be outside the repo)"),
    force: bool = typer.Option(False, "--force", help="Allow editing files with uncommitted changes or outside git"),
    config: Optional[str] = typer.Option(None, "--config", help="Path to aysal-scan.toml (for custom rules)"),
) -> None:
    """Remove found secrets from your files and prepare the git-history clean-up (dry run by default)."""
    cfg_path = Path(config) if config else find_config()
    try:
        cfg = load_config(cfg_path) if cfg_path else {}
        register_custom_patterns(compile_rules(cfg.get("rules", [])))
    except ConfigError as exc:
        _fail(str(exc))
    cutoff = _parse_severity(min_severity, "--min-severity")
    target = Path(path).resolve()
    if not target.is_dir():
        _fail(f"fix needs a local directory, got: {path}")
    configure_ignore(None, False)

    findings, raw_values, _stats = scan_directory_ex(target)
    findings = [f for f in deduplicate(findings) if f.severity.at_least(cutoff)]
    history_findings: list[Finding] = []
    if include_history:
        try:
            hist = scan_commits_ex(target, all_refs=True)
        except GitScanError as exc:
            _fail(str(exc))
        tree_ids = {f.id for f in findings}
        history_findings = [f for f in deduplicate(hist.findings)
                            if f.severity.at_least(cutoff) and f.id not in tree_ids]
        raw_values.update({f.id: hist.raw_values.get(f.id, "") for f in history_findings})

    plan = build_plan(findings, raw_values, replacement)
    for f in history_findings:
        needles, reason = needles_for(f, raw_values.get(f.id, ""))
        if reason or not needles:
            plan.manual.append((f, "only in git history: " + (
                reason or f"drop the file with: git filter-repo --path {f.file_path} --invert-paths")))
        else:
            plan.needles[f.id] = needles
        plan.history_only.append(f)

    if not findings and not history_findings:
        console.print("[bold green]OK Nothing to fix.[/bold green]")
        return

    table = Table(box=box.SIMPLE, show_header=True, header_style="bold")
    for col in ("File", "Type", "Secret", "Occurrences"):
        table.add_column(col)
    for e in plan.edits:
        table.add_row(escape(_rel(e.path, target)), escape(e.secret_type.value), escape(e.masked), str(e.occurrences))
    console.print(table)
    for f, reason in plan.manual:
        console.print(f"[yellow]Manual:[/yellow] {escape(f.secret_type.value)} in "
                      f"{escape(_rel(Path(f.file_path), target))}: {escape(reason)}")

    if write_replacements_to:
        out = Path(write_replacements_to)
        if is_inside(out, target) and not force:
            _fail("--write-replacements must point OUTSIDE the repository "
                  "(it contains secrets and must never be committed).")
        n = write_replacements(out, plan, replacement)
        console.print(f"[bold red]Wrote {n} replacement rule(s) to {escape(str(out))}. "
                      "This file CONTAINS SECRETS: delete it when you are done.[/bold red]")

    exit_code = 0
    if not apply:
        console.print(f"\n[bold]Dry run:[/bold] {len(plan.files)} file(s) would change. "
                      "Re-run with --apply to modify them.")
    else:
        unsafe = unsafe_files(plan)
        if unsafe and not force:
            for p_, state in unsafe:
                status.print(f"[red]Refusing:[/red] {escape(_rel(p_, target))} is {state}. Commit or stash first "
                             "so the edit can be undone with git, or use --force.")
            raise typer.Exit(EXIT_ERROR)
        changed = apply_plan(findings, raw_values, plan, replacement)
        console.print(f"\n[bold green]OK Modified {len(changed)} file(s).[/bold green] "
                      "Undo any file with: git checkout -- <file>")
        after, _raw, _st = scan_directory_ex(target)
        manual_ids = {f.id for f, _ in plan.manual}
        remaining = ({f.id for f in deduplicate(after)} & {f.id for f in findings}) - manual_ids
        if remaining:
            status.print(f"[red]{len(remaining)} finding(s) are still present after the edit.[/red]")
            exit_code = EXIT_FINDINGS
        if plan.manual:
            exit_code = EXIT_FINDINGS

    console.print()
    for line in next_steps(findings + history_findings, write_replacements_to):
        console.print(escape(line))
    if exit_code:
        raise typer.Exit(exit_code)


def _rel(path: Path, root: Path) -> str:
    try:
        return path.resolve().relative_to(root).as_posix()
    except ValueError:
        return str(path)


@app.command("install-hook")
def install_hook(
    path: str = typer.Argument(".", help="Repository to install the hook into"),
    force: bool = typer.Option(False, "--force", help="Replace an existing pre-commit hook (it is backed up)"),
) -> None:
    """Install a git pre-commit hook that blocks commits adding HIGH+ secrets."""
    hook = _hook_path(Path(path).resolve())
    hook.parent.mkdir(parents=True, exist_ok=True)

    if hook.exists():
        existing = hook.read_text(encoding="utf-8", errors="ignore")
        if HOOK_MARKER not in existing:
            if not force:
                _fail(f"A pre-commit hook already exists at {hook}. Use --force to replace it (a backup is kept).")
            backup = hook.with_name("pre-commit.aysal-backup")
            shutil.copyfile(hook, backup)
            status.print(f"[yellow]Existing hook backed up to {escape(str(backup))}[/yellow]")

    hook.write_text(HOOK_SCRIPT, encoding="utf-8", newline="\n")  # LF: a CRLF shebang breaks the hook
    hook.chmod(hook.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    console.print(f"[green]Installed pre-commit hook:[/green] {escape(str(hook))}")
    console.print("[dim]Remove it with: aysal-scan uninstall-hook[/dim]")


@app.command("uninstall-hook")
def uninstall_hook(
    path: str = typer.Argument(".", help="Repository to remove the hook from"),
) -> None:
    """Remove the pre-commit hook installed by `install-hook` (never touches other hooks)."""
    hook = _hook_path(Path(path).resolve())
    if not hook.exists():
        console.print("No pre-commit hook is installed.")
        return
    if HOOK_MARKER not in hook.read_text(encoding="utf-8", errors="ignore"):
        _fail(f"{hook} was not installed by aysal-scan; refusing to remove it.")
    hook.unlink()
    backup = hook.with_name("pre-commit.aysal-backup")
    if backup.exists():
        shutil.move(str(backup), str(hook))
        console.print("[green]Removed the aysal-scan hook and restored your previous hook.[/green]")
    else:
        console.print("[green]Removed the aysal-scan hook.[/green]")


@app.command()
def ui() -> None:
    """Interactive menu-driven interface — no flags needed."""
    try:
        import questionary
    except ImportError:
        status.print("[red]Run: pip install aysal-scan\\[ui][/red]")
        raise typer.Exit(EXIT_ERROR) from None

    console.print()
    console.rule("[bold cyan] Aysal-Scan Interactive Mode[/bold cyan]")
    console.print()

    scan_mode = questionary.select(
        "What do you want to scan?",
        choices=[
            "Current directory (.)",
            "A specific path",
            "Staged git changes only",
            "Last N commits",
            "Full git history",
        ],
    ).ask()

    if scan_mode is None:
        raise typer.Exit(0)

    target = Path(".").resolve()
    raw_scan_path = None
    commits_n = None
    is_full_history = scan_mode == "Full git history"

    if scan_mode == "A specific path":
        path_input = questionary.text("Enter the path or git URL to scan:").ask()
        if not path_input:
            raise typer.Exit(0)
        path_input = path_input.strip()
        if _is_git_url(path_input):
            raw_scan_path = path_input
        else:
            target = Path(path_input).resolve()

    elif scan_mode == "Last N commits":
        n_input = questionary.text("How many commits to scan?", default="10").ask()
        try:
            commits_n = max(1, int(n_input or "10"))
        except ValueError:
            commits_n = 10

    mode_map = {
        "Current directory (.)": "directory",
        "A specific path": "directory",
        "Staged git changes only": "staged",
        "Last N commits": "commits",
        "Full git history": "full_history",
    }
    mode = mode_map[scan_mode]

    blast = questionary.confirm(
        "Verify found credentials with their providers? (read-only API calls using the credentials)",
        default=True,
    ).ask()
    no_blast_radius = not blast if blast is not None else True

    fmt_choice = questionary.select(
        "Output format?",
        choices=[
            "Terminal (coloured output)",
            "HTML report (open in browser)",
            "Markdown (for PRs / job summaries)",
            "JSON (for scripts/CI)",
        ],
    ).ask()
    if fmt_choice is None:
        raise typer.Exit(0)

    format_map = {
        "Terminal (coloured output)": "terminal",
        "HTML report (open in browser)": "html",
        "Markdown (for PRs / job summaries)": "markdown",
        "JSON (for scripts/CI)": "json",
    }
    fmt = format_map[fmt_choice]

    output_path = None
    if fmt == "html":
        output_path = questionary.text("Save HTML report as:", default="aysal-scan-report.html").ask()
    elif fmt in ("json", "markdown"):
        ext = "json" if fmt == "json" else "md"
        if questionary.confirm("Save to file? (No = print to terminal)", default=False).ask():
            output_path = questionary.text("Save as:", default=f"aysal-scan-report.{ext}").ask()

    min_sev_choice = questionary.select(
        "Minimum severity to show?",
        choices=[
            "CRITICAL only", "HIGH and above", "MEDIUM and above",
            "LOW and above", "Everything (INFO)",
        ],
        default="HIGH and above",
    ).ask()
    sev_map = {
        "CRITICAL only": "CRITICAL",
        "HIGH and above": "HIGH",
        "MEDIUM and above": "MEDIUM",
        "LOW and above": "LOW",
        "Everything (INFO)": "INFO",
    }
    min_severity = sev_map.get(min_sev_choice or "HIGH and above", "HIGH")

    console.print()
    console.print(f"  [bold cyan]Target   :[/bold cyan]  {escape(str(raw_scan_path if raw_scan_path else target))}")
    console.print(f"  [bold cyan]Mode     :[/bold cyan]  {escape(scan_mode)}")
    console.print(f"  [bold cyan]Verify   :[/bold cyan]  {'yes' if not no_blast_radius else 'no'}")
    console.print(f"  [bold cyan]Format   :[/bold cyan]  {fmt}")
    console.print(f"  [bold cyan]Severity :[/bold cyan]  {min_severity} and above")
    console.print()

    opts = ScanOptions(
        mode=mode, commits=commits_n, no_blast_radius=no_blast_radius, fmt=fmt,
        output=output_path, min_severity=min_severity, no_fail=True,
    )
    configure_ignore(None, False)
    register_custom_patterns([])

    # Resolve (clone if remote) ONCE, before the loop, so "Rescan" reuses the same clone.
    try:
        target, is_temp = _resolve_target(raw_scan_path if raw_scan_path else str(target), full_history=is_full_history)
    except typer.Exit:
        raise
    try:
        while True:
            try:
                _run_scan(target, opts)
            except GitScanError as exc:
                status.print(f"[bold red]Error:[/bold red] {escape(str(exc))}")

            console.print()
            action = questionary.select(
                "What would you like to do next?",
                choices=["Rescan same target", "Start a new scan", "Exit"],
            ).ask()

            if action is None or action == "Exit":
                console.print("[dim]Goodbye.[/dim]")
                break
            elif action == "Start a new scan":
                ui()
                break
    finally:
        if is_temp:
            _rmtree(target)


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"[bold green]Aysal-Scan v{__version__}[/bold green]")
        raise typer.Exit()


@app.callback()
def _main(
    version: bool = typer.Option(
        False, "--version", "-v", callback=_version_callback, is_eager=True, help="Show version"
    ),
) -> None:
    """Find leaked secrets in git repositories and measure what each one can access."""
    _make_streams_safe()


@app.command()
def verifiers(
    json_out: bool = typer.Option(False, "--json", help="Machine-readable output"),
) -> None:
    """List every network request verification can make, so you can audit it before a scan.

    Built from the real checker classes. Verification only happens for findings that need it and
    never with --no-blast-radius.
    """
    from aysal_scan.blast_radius.plan import describe_verifiers

    rows = describe_verifiers()
    if json_out:
        console.print_json(_json.dumps(rows))
        return
    table = Table(box=box.SIMPLE_HEAD, show_lines=False)
    for col in ("Secret type", "Request", "Endpoint", "Default"):
        table.add_column(col, overflow="fold")
    for r in rows:
        kind = "/".join(r["methods"]) + ("" if r["read_only"] else "  (WRITE-TYPE)")
        table.add_row(escape(r["secret_type"]), escape(kind), escape("\n".join(r["endpoints"])),
                      "on" if r["default_on"] else "[yellow]opt-in[/yellow]")
    console.print(table)
    console.print(f"{len(rows)} verifiers. A credential is only sent to the provider its format identifies.")


@app.command()
def rules(
    json_out: bool = typer.Option(False, "--json", help="Machine-readable output"),
) -> None:
    """List every built-in detection rule with its default severity."""
    from aysal_scan.scanner.patterns import PATTERNS

    data = [
        {"rule_id": p.rule_id, "secret_type": p.secret_type.value,
         "severity": p.default_severity.value, "keywords": list(p.keywords),
         "needs_context": bool(p.requires_context)}
        for p in PATTERNS
    ]
    if json_out:
        console.print_json(_json.dumps(data))
        return
    table = Table(box=box.SIMPLE_HEAD)
    for col in ("Rule", "Secret type", "Severity", "Needs context"):
        table.add_column(col, overflow="fold")
    for d in data:
        table.add_row(str(d["rule_id"]), escape(str(d["secret_type"])), str(d["severity"]), "yes" if d["needs_context"] else "")
    console.print(table)
    console.print(f"{len(data)} rules.")


def main() -> None:
    """Console-script entry point.

    Anything unexpected becomes exit code 2 ("the scan could not run") with a one-line message,
    never exit code 1, which means "secrets found". Set AYSAL_SCAN_DEBUG=1 to see the traceback.
    """
    _make_streams_safe()
    try:
        app()
    except KeyboardInterrupt:
        status.print("[yellow]Interrupted.[/yellow]")
        sys.exit(130)
    except Exception as exc:  # noqa: BLE001 - last line of defence, deliberately broad
        if os.environ.get("AYSAL_SCAN_DEBUG"):
            raise
        status.print(
            f"[bold red]Error:[/bold red] unexpected {type(exc).__name__}: {escape(str(exc))}\n"
            "[dim]The scan did not complete. Re-run with AYSAL_SCAN_DEBUG=1 for the full traceback "
            "and please report it.[/dim]"
        )
        sys.exit(EXIT_ERROR)


if __name__ == "__main__":
    main()
