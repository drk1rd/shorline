"""Command-line interface."""

from __future__ import annotations

import json
import sys
from dataclasses import replace
from importlib import resources
from pathlib import Path
from typing import Annotated

import typer
from rich.markdown import Markdown

from shorline import __version__
from shorline.config import Config, ConfigError, load_config
from shorline.models import Category, Finding, ScanResult, Severity

QUICKSTART = "Quickstart:  shorline scan .    shorline probe example.com    shorline scan . --fix"

app = typer.Typer(
    name="shorline",
    help="Find every RSA and elliptic-curve dependency in your code, configs, keys and servers, then fix them.",
    no_args_is_help=False,
    add_completion=False,
    rich_markup_mode=None,
    pretty_exceptions_enable=False,
)

FAIL_LEVELS = ("critical", "high", "medium", "low", "none")
EXIT_OK, EXIT_FINDINGS, EXIT_USAGE, EXIT_INTERNAL = 0, 1, 2, 3


def _stdout_is_tty() -> bool:
    try:
        return sys.stdout.isatty()
    except (AttributeError, ValueError):
        return False


def _usage(msg: str) -> typer.Exit:
    typer.echo(f"error: {msg}", err=True)
    return typer.Exit(EXIT_USAGE)


def should_fail(findings: list[Finding], fail_on: str) -> bool:
    if fail_on == "none":
        return False
    threshold = Severity.parse(fail_on).rank
    return any(
        f.severity.rank >= threshold
        for f in findings
        if f.category
        in (
            Category.QUANTUM_VULNERABLE,
            Category.SECRET,
            Category.CLASSICAL_WEAK,
            Category.NOT_AGILE,
        )
    )


def _emit(text: str, output: Path | None) -> None:
    if output:
        output.write_text(text, "utf-8")
    else:
        try:
            sys.stdout.write(text)
        except UnicodeEncodeError:  # e.g. a cp1252 console on Windows
            sys.stdout.flush()
            sys.stdout.buffer.write(text.encode("utf-8"))
        sys.stdout.flush()


def _display(path: Path) -> str:
    s = str(path)
    if path.is_absolute():
        return s
    return s if s.startswith((".", "/")) else f"./{s}"


@app.callback(invoke_without_command=True)
def _root(ctx: typer.Context) -> None:
    if ctx.invoked_subcommand is None:
        typer.echo(ctx.get_help())
        typer.echo("")
        typer.echo(QUICKSTART)


def _load_cfg(path: Path) -> Config:
    try:
        return load_config(path.resolve())
    except ConfigError as exc:
        raise _usage(str(exc)) from exc


# ---------------------------------------------------------------- scan
@app.command()
def scan(
    path: Annotated[Path, typer.Argument(help="Directory or file to scan.")] = Path("."),
    format: Annotated[
        str | None, typer.Option("--format", "-f", help="terminal|json|sarif|cbom|markdown")
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the report to FILE.")
    ] = None,
    fail_on: Annotated[
        str | None, typer.Option("--fail-on", help="critical|high|medium|low|none")
    ] = None,
    hygiene: Annotated[
        bool,
        typer.Option("--hygiene", help="Include classical-weak findings (MD5/SHA-1, RSA<2048)."),
    ] = False,
    show_all: Annotated[
        bool, typer.Option("--all", help="Include low-confidence findings (e.g. in comments).")
    ] = False,
    fix: Annotated[
        bool, typer.Option("--fix", help="Generate config fixes as shorline-fixes.patch.")
    ] = False,
    apply: Annotated[
        bool, typer.Option("--apply", help="With --fix: edit files in place.")
    ] = False,
    branch: Annotated[
        bool, typer.Option("--branch", help="With --fix: commit fixes on branch shorline/pq-fixes.")
    ] = False,
    baseline: Annotated[
        Path | None,
        typer.Option("--baseline", help="Suppress findings listed in this baseline file."),
    ] = None,
    jobs: Annotated[
        int | None, typer.Option("--jobs", "-j", help="Worker processes (default: CPU count).")
    ] = None,
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="Print score and counts only.")
    ] = False,
) -> None:
    """Scan a repository or directory: code, dependencies, configs, keys and certificates. Offline."""
    from shorline.engine import scan_path
    from shorline.reporters import FORMATS, render

    if not path.exists():
        raise _usage(f"path not found: {path}")
    if format is not None and format not in FORMATS:
        raise _usage(f"unknown format {format!r}; choose from {', '.join(FORMATS)}")
    if (apply or branch) and not fix:
        raise _usage("--apply and --branch require --fix")
    if apply and branch:
        raise _usage("use either --apply or --branch, not both")
    cfg = _load_cfg(path)
    if fail_on is not None:
        cfg.fail_on = fail_on.lower()
    if cfg.fail_on not in FAIL_LEVELS:
        raise _usage(f"--fail-on must be one of {', '.join(FAIL_LEVELS)}")
    cfg.hygiene = cfg.hygiene or hygiene
    cfg.show_all = show_all
    if jobs is not None:
        if jobs < 1:
            raise _usage("--jobs must be >= 1")
        cfg.jobs = jobs

    try:
        result = scan_path(path, cfg, baseline_path=baseline)
    except ConfigError as exc:
        raise _usage(str(exc)) from exc

    fmt = format or ("terminal" if ((_stdout_is_tty() or quiet) and output is None) else "json")
    from shorline.fixers import plan_fixes

    fixes = plan_fixes(path.resolve(), result.findings)

    if fmt == "terminal" and output is None:
        from shorline.reporters.terminal import make_console, print_report

        print_report(
            result,
            make_console(),
            quiet=quiet,
            display_path=_display(path),
            fixable=len(fixes),
            show_notes=show_all,
        )
    elif quiet and fmt == "terminal":
        _emit(render(result, "terminal", quiet=True), output)
    else:
        _emit(
            render(result, fmt, display_path=_display(path), fixable=len(fixes))
            if fmt == "terminal"
            else render(result, fmt),
            output,
        )

    if fix:
        _do_fix(path.resolve(), fixes, apply=apply, branch=branch)

    raise typer.Exit(EXIT_FINDINGS if should_fail(result.findings, cfg.fail_on) else EXIT_OK)


def _do_fix(root: Path, fixes: list, *, apply: bool, branch: bool) -> None:
    from shorline.fixers.base import GitError, apply_fixes, apply_on_branch, write_patch

    err = sys.stderr
    if not fixes:
        print("shorline --fix: no automatic config fixes available.", file=err)
        return
    notes = sorted({f.runtime_note for f in fixes})
    print("", file=err)
    print("RUNTIME REQUIREMENTS (read before deploying):", file=err)
    for n in notes:
        print(f"  ! {n}", file=err)
    print("", file=err)
    base = root if root.is_dir() else root.parent
    if branch:
        try:
            name = apply_on_branch(base, fixes)
        except GitError as exc:
            print(f"error: {exc}", file=err)
            raise typer.Exit(EXIT_USAGE) from exc
        print(
            f"Committed {len(fixes)} fix(es) on branch {name}. Nothing was pushed. To open a PR:",
            file=err,
        )
        print(f"  git push -u origin {name} && gh pr create --fill", file=err)
        return
    if apply:
        written = apply_fixes(base, fixes)
        print(f"Applied fixes to {len(written)} file(s): {', '.join(written)}", file=err)
        return
    out = Path.cwd() / "shorline-fixes.patch"
    patch = write_patch(fixes, out)
    print(patch, file=err)
    print(
        f"Wrote {out.name}. Review it, then apply with: git apply {out.name}  (or rerun with --fix --apply)",
        file=err,
    )


# ---------------------------------------------------------------- probe
@app.command()
def probe(
    targets: Annotated[
        list[str] | None, typer.Argument(help="host, host:port, https://host, ssh://host[:port]")
    ] = None,
    targets_file: Annotated[
        Path | None, typer.Option("--targets", help="File with one target per line.")
    ] = None,
    timeout: Annotated[float, typer.Option("--timeout", help="Seconds per connection.")] = 5.0,
    format: Annotated[
        str | None, typer.Option("--format", "-f", help="terminal|json|sarif|cbom|markdown")
    ] = None,
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
    fail_on: Annotated[str, typer.Option("--fail-on")] = "none",
    concurrency: Annotated[
        int, typer.Option("--concurrency", "-c", help="Targets probed at once (1-16).")
    ] = 5,
) -> None:
    """Probe live TLS / SSH servers you name for post-quantum key exchange. The only networked command."""
    from shorline.probes import ProbeError, parse_target
    from shorline.probes import ssh as ssh_probe
    from shorline.probes import tls as tls_probe
    from shorline.reporters import FORMATS, render
    from shorline.scoring import score_findings

    items = list(targets or [])
    if targets_file:
        try:
            for line in targets_file.read_text("utf-8").splitlines():
                s = line.split("#", 1)[0].strip()
                if s:
                    items.append(s)
        except OSError as exc:
            raise _usage(f"cannot read {targets_file}: {exc}") from exc
    if not items:
        raise _usage("give at least one target (or --targets FILE)")
    if format is not None and format not in FORMATS:
        raise _usage(f"unknown format {format!r}")
    if fail_on not in FAIL_LEVELS:
        raise _usage(f"--fail-on must be one of {', '.join(FAIL_LEVELS)}")
    if timeout <= 0:
        raise _usage("--timeout must be > 0")
    if not 1 <= concurrency <= 16:
        raise _usage("--concurrency must be between 1 and 16")
    parsed = []
    for t in items:
        try:
            parsed.append(parse_target(t))
        except (ProbeError, ValueError) as exc:
            raise _usage(f"bad target {t!r}: {exc}") from exc

    fmt = format or ("terminal" if (_stdout_is_tty() and output is None) else "json")
    findings: list[Finding] = []
    errors: list[str] = []
    from concurrent.futures import ThreadPoolExecutor

    def run(t: tuple[str, str, int]) -> ssh_probe.SshProbeReport | tls_probe.TlsProbeReport:
        scheme, host, port = t
        if scheme == "ssh":
            return ssh_probe.probe(host, port, timeout)
        return tls_probe.probe(host, port, timeout)

    with ThreadPoolExecutor(max_workers=min(concurrency, len(parsed))) as pool:
        results = list(pool.map(run, parsed))  # keeps input order
    reports = []
    for (scheme, _, _), rep in zip(parsed, results, strict=True):
        reports.append((scheme, rep))
        findings.extend(rep.findings)
        errors.extend(f"{rep.target}: {e}" for e in rep.errors)

    score, grade = score_findings(findings)
    result = ScanResult(
        "probe:" + ",".join(f"{h}:{p}" for _, h, p in parsed),
        findings,
        len(parsed),
        0.0,
        score,
        grade,
        0,
        errors,
    )
    if fmt == "terminal" and output is None:
        _print_probe(reports)
    else:
        _emit(render(result, fmt), output)
    code = EXIT_FINDINGS if should_fail(findings, fail_on) else EXIT_OK
    if errors and not findings:
        code = EXIT_INTERNAL
    raise typer.Exit(code)


def _print_probe(reports: list) -> None:
    from rich.text import Text

    from shorline.reporters.terminal import make_console

    c = make_console()
    for scheme, rep in reports:
        c.print()
        c.print(Text(f" {rep.target}", style="bold"))
        if scheme == "ssh":
            k = rep.kexinit
            if k:
                c.print(f"  Server         {k.banner}")
        for f in rep.findings:
            if f.category == Category.PQ_READY:
                status = Text("✓ PQ-ready", style="green")
            elif f.category == Category.QUANTUM_VULNERABLE:
                extra = (
                    " (signatures; lower urgency)"
                    if f.primitive in ("certificate", "signature")
                    else ""
                )
                status = Text(
                    f"● quantum-vulnerable{extra}", style="red" if not extra else "yellow"
                )
            else:
                status = Text(f"· {f.category.value}", style="dim")
            label = {
                "key-exchange": "Key exchange",
                "certificate": "Certificate",
                "signature": "Host keys",
            }.get(f.primitive, f.primitive)
            c.print(Text.assemble(f"  {label:<14} ", f"{f.title:<48} ", status))
            if f.primitive == "certificate" and f.details.get("not_after"):
                c.print(f"  {'Expires':<14} {f.details['not_after']}")
        for e in rep.errors:
            c.print(Text(f"  error          {e}", style="yellow"))
    c.print()


# ---------------------------------------------------------------- badge / baseline
@app.command()
def badge(
    path: Annotated[Path, typer.Argument()] = Path("."),
    endpoint_json: Annotated[
        Path | None, typer.Option("--endpoint-json", help="Write shields.io endpoint JSON to FILE.")
    ] = None,
) -> None:
    """Print README badge markdown for the PQ readiness score."""
    from shorline.engine import scan_path
    from shorline.reporters.badge import badge_markdown
    from shorline.reporters.badge import endpoint_json as ej

    if not path.exists():
        raise _usage(f"path not found: {path}")
    result = scan_path(path, _load_cfg(path))
    typer.echo(badge_markdown(result.score, result.grade))
    if endpoint_json:
        endpoint_json.write_text(ej(result.score, result.grade), "utf-8")
        typer.echo(f"wrote {endpoint_json}", err=True)


@app.command("baseline")
def baseline_cmd(
    path: Annotated[Path, typer.Argument()] = Path("."),
    output: Annotated[Path | None, typer.Option("--output", "-o")] = None,
) -> None:
    """Record current findings so CI fails only on new ones."""
    from shorline.engine import scan_path

    if not path.exists():
        raise _usage(f"path not found: {path}")
    cfg = _load_cfg(path)
    cfg = replace(cfg, baseline_file=None)
    result = scan_path(path, cfg)
    base = path if path.is_dir() else path.parent
    out = output or base / ".shorline-baseline.json"
    data = {
        "tool": "shorline",
        "version": __version__,
        "fingerprints": sorted(
            (
                {"fingerprint": f.fingerprint, "rule_id": f.rule_id, "path": f.path or f.target}
                for f in result.findings
                if f.category != Category.PQ_READY
            ),
            key=lambda d: (d["rule_id"], d["path"] or "", d["fingerprint"]),
        ),
    }
    out.write_text(json.dumps(data, indent=2) + "\n", "utf-8")
    typer.echo(f"wrote {len(data['fingerprints'])} fingerprint(s) to {out}")


# ---------------------------------------------------------------- explain / rules / version
def all_rules() -> list[dict[str, object]]:
    from shorline.catalog import CATALOG
    from shorline.rules import load_code_rules

    out: list[dict[str, object]] = []
    for r in load_code_rules():
        out.append(
            {
                "id": r.id,
                "title": r.title,
                "category": r.category.value,
                "severity": r.severity.value,
                "algorithm": r.algorithm,
                "languages": r.languages,
                "guide": r.guide_name,
                "remediation": r.remediation,
                "references": r.references,
                "fixable": False,
            }
        )
    for c in CATALOG.values():
        out.append(
            {
                "id": c.id,
                "title": c.title,
                "category": c.category.value,
                "severity": c.severity.value,
                "algorithm": c.algorithm,
                "languages": [],
                "guide": c.guide,
                "remediation": c.remediation,
                "references": list(c.references),
                "fixable": c.fixable,
            }
        )
    return out


def read_guide(name: str) -> str:
    return resources.files("shorline.guides").joinpath(f"{name}.md").read_text("utf-8")


@app.command()
def explain(rule_id: Annotated[str, typer.Argument(help="e.g. SL-TLS-001")]) -> None:
    """Print the migration guide for a rule."""
    from shorline.reporters.terminal import make_console

    rid = rule_id.strip().upper()
    rule = next((r for r in all_rules() if r["id"] == rid), None)
    if rule is None:
        raise _usage(f"unknown rule {rule_id}; see `shorline rules`")
    c = make_console()
    c.print(
        f"[bold]{rule['id']}[/bold]  {rule['title']}  [dim]({rule['category']}, {rule['severity']})[/dim]"
    )
    c.print()
    c.print(str(rule["remediation"]))
    c.print()
    guide = str(rule["guide"] or "hybrid-why")
    try:
        c.print(Markdown(read_guide(guide)))
    except (FileNotFoundError, OSError):
        c.print(f"[dim]No guide found for {guide}.[/dim]")


@app.command("rules")
def rules_cmd(
    format: Annotated[str, typer.Option("--format", "-f", help="terminal|json")] = "terminal",
) -> None:
    """List all rules."""
    rules = all_rules()
    if format == "json":
        typer.echo(json.dumps(rules, indent=2))
        return
    if format != "terminal":
        raise _usage("--format must be terminal or json")
    from rich.table import Table

    from shorline.reporters.terminal import make_console

    t = Table(box=None, header_style="bold")
    for col in ("id", "category", "severity", "title"):
        t.add_column(col)
    for r in rules:
        t.add_row(str(r["id"]), str(r["category"]), str(r["severity"]), str(r["title"]))
    make_console().print(t)


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(f"shorline {__version__}")


def main() -> None:
    try:
        app(standalone_mode=True)
    except SystemExit:
        raise
    except KeyboardInterrupt:
        sys.exit(130)
    except Exception as exc:  # pragma: no cover - last-resort guard
        print(f"shorline: internal error: {exc!r}", file=sys.stderr)
        sys.exit(EXIT_INTERNAL)
