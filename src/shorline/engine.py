"""Scan orchestration: walk files, run detectors, suppress, dedup, sort, score."""

from __future__ import annotations

import os
import re
import time
from collections.abc import Iterable, Sequence
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path, PurePosixPath

from shorline.config import Config, load_baseline
from shorline.detectors import agility
from shorline.detectors.agility import AgilityDetector
from shorline.detectors.base import Detector, decode, is_test_path
from shorline.detectors.code_rules import CodeRulesDetector
from shorline.detectors.configs import ConfigsDetector
from shorline.detectors.dependencies import DependenciesDetector
from shorline.detectors.iac import IacDetector
from shorline.detectors.jwt import JwtDetector
from shorline.detectors.keys_certs import KeysCertsDetector
from shorline.models import CONFIDENCE_RANK, Category, Finding, ScanResult
from shorline.scoring import score_findings
from shorline.walker import WalkedFile, Walker, read_file

PARALLEL_THRESHOLD = 400
CHUNK = 64

_SUPPRESS = re.compile(
    r"shorline:\s*ignore(?P<file>-file)?"
    r"(?P<ids>(?:\s+[A-Z0-9][A-Z0-9\-]*(?:\s*,\s*[A-Z0-9][A-Z0-9\-]*)*)?)"
    r"(?:\s*--\s*(?P<reason>.*))?",
    re.IGNORECASE,
)
FILE_WIDE = 0  # pseudo line number for `shorline: ignore-file`

CATEGORY_ORDER = {
    Category.SECRET: 0,
    Category.QUANTUM_VULNERABLE: 1,
    Category.CLASSICAL_WEAK: 2,
    Category.NOT_AGILE: 3,
    Category.INFO: 4,
    Category.PQ_READY: 5,
}


def build_detectors(disabled: Iterable[str] = ()) -> list[Detector]:
    return [
        CodeRulesDetector(disabled=disabled),
        DependenciesDetector(),
        KeysCertsDetector(),
        ConfigsDetector(),
        IacDetector(),
        JwtDetector(),
        AgilityDetector(),
    ]


_COMMENT_ONLY = re.compile(r"^\s*(#|//|/\*|\*|--|;|<!--)")


def _suppressions(text: str) -> tuple[dict[int, tuple[set[str] | None, bool]], list[int]]:
    """Map line -> (suppressed rule ids or None for all, comment-only line). Also lines missing a reason."""
    sup: dict[int, tuple[set[str] | None, bool]] = {}
    no_reason: list[int] = []
    if "shorline:" not in text.lower():
        return sup, no_reason
    for i, line in enumerate(text.splitlines(), 1):
        m = _SUPPRESS.search(line)
        if not m:
            continue
        ids_raw = (m.group("ids") or "").strip()
        ids = {x.strip().upper() for x in ids_raw.split(",") if x.strip()} or None
        if m.group("file"):
            prev = sup.get(FILE_WIDE, (set(), True))[0]
            sup[FILE_WIDE] = (None if ids is None or prev is None else prev | ids, True)
        else:
            sup[i] = (ids, bool(_COMMENT_ONLY.match(line)))
        if not (m.group("reason") or "").strip():
            no_reason.append(i)
    return sup, no_reason


def _is_suppressed(f: Finding, sup: dict[int, tuple[set[str] | None, bool]]) -> bool:
    """A suppression applies to its own line, the next line when it stands alone, or the whole
    file (`shorline: ignore-file`)."""
    rid = f.rule_id.upper()
    if rid == agility.OBSERVATION:
        rid = "SL-AGILE-001"
    if FILE_WIDE in sup:
        ids = sup[FILE_WIDE][0]
        if ids is None or rid in ids:
            return True
    if not f.location or not f.location.line:
        return False
    line = f.location.line
    for ln, need_standalone in ((line, False), (line - 1, True)):
        if ln in sup:
            ids, standalone = sup[ln]
            if need_standalone and not standalone:
                continue
            if ids is None or rid in ids:
                return True
    return False


def scan_bytes(
    detectors: Sequence[Detector], rel: str, content: bytes
) -> tuple[list[Finding], int, list[str]]:
    """Run all applicable detectors over one file. Returns (findings, suppressed_count, warnings)."""
    path = PurePosixPath(rel)
    findings: list[Finding] = []
    for d in detectors:
        if d.applies_to(path):
            findings.extend(d.scan(path, content))
    if not findings:
        return [], 0, []
    warnings: list[str] = []
    sup, no_reason = _suppressions(decode(content))
    for ln in no_reason:
        warnings.append(f"{rel}:{ln}: shorline ignore comment without a reason (add '-- reason')")
    kept = [f for f in findings if not _is_suppressed(f, sup)]
    suppressed = len(findings) - len(kept)
    if is_test_path(rel):
        for f in kept:
            if f.category in (
                Category.QUANTUM_VULNERABLE,
                Category.CLASSICAL_WEAK,
                Category.SECRET,
            ):
                f.severity = f.severity.bump(-1)
            if "test" not in f.tags:
                f.tags.append("test")
    return kept, suppressed, warnings


# ---------------------------------------------------------------- worker plumbing
_WORKER_DETECTORS: list[Detector] | None = None


def _init_worker(disabled: list[str]) -> None:
    global _WORKER_DETECTORS
    _WORKER_DETECTORS = build_detectors(disabled)


def _scan_chunk(items: list[tuple[str, str]]) -> tuple[list[Finding], int, list[str]]:
    assert _WORKER_DETECTORS is not None
    out: list[Finding] = []
    sup = 0
    warns: list[str] = []
    for abs_path, rel in items:
        data = read_file(WalkedFile(Path(abs_path), rel))
        if data is None:
            continue
        f, s, w = scan_bytes(_WORKER_DETECTORS, rel, data)
        out.extend(f)
        sup += s
        warns.extend(w)
    return out, sup, warns


def _dedup(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple[object, ...]] = set()
    out = []
    for f in findings:
        key = (f.rule_id, f.path, f.location.line if f.location else None, f.target, f.title)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    return out


def sort_findings(findings: list[Finding]) -> list[Finding]:
    return sorted(
        findings,
        key=lambda f: (
            CATEGORY_ORDER.get(f.category, 9),
            -f.severity.rank,
            f.path or f.target or "",
            (f.location.line or 0) if f.location else 0,
            f.rule_id,
        ),
    )


def filter_findings(
    findings: list[Finding], config: Config, baseline: set[str]
) -> tuple[list[Finding], int]:
    disabled = set(config.disable_rules)
    out = []
    dropped = 0
    for f in findings:
        if f.rule_id in disabled:
            continue
        if f.category == Category.CLASSICAL_WEAK and not config.hygiene:
            continue
        if not config.show_all and CONFIDENCE_RANK.get(f.confidence, 2) == 0:
            continue
        if f.fingerprint in baseline:
            dropped += 1
            continue
        out.append(f)
    return out, dropped


def scan_path(
    root: Path, config: Config | None = None, *, baseline_path: Path | None = None
) -> ScanResult:
    start = time.perf_counter()
    root = root.resolve()
    if config is None:
        from shorline.config import load_config

        config = load_config(root)
    base_dir = root if root.is_dir() else root.parent
    baseline: set[str] = set()
    bpath = baseline_path or (base_dir / config.baseline_file if config.baseline_file else None)
    if bpath is not None:
        baseline = load_baseline(bpath)

    walker = Walker(root, max_file_size=config.max_file_size, exclude=config.exclude)
    files = list(walker)
    raw: list[Finding] = []
    suppressed = 0
    warnings: list[str] = []

    jobs = config.jobs if config.jobs is not None else (os.cpu_count() or 1)
    if jobs > 1 and len(files) >= PARALLEL_THRESHOLD:
        items = [(str(wf.abs_path), wf.rel_path) for wf in files]
        chunks = [items[i : i + CHUNK] for i in range(0, len(items), CHUNK)]
        with ProcessPoolExecutor(
            max_workers=jobs, initializer=_init_worker, initargs=(config.disable_rules,)
        ) as ex:
            for f, s, w in ex.map(_scan_chunk, chunks):
                raw.extend(f)
                suppressed += s
                warnings.extend(w)
    else:
        detectors = build_detectors(config.disable_rules)
        for wf in files:
            data = read_file(wf)
            if data is None:
                continue
            f, s, w = scan_bytes(detectors, wf.rel_path, data)
            raw.extend(f)
            suppressed += s
            warnings.extend(w)

    observations = [f for f in raw if f.rule_id == agility.OBSERVATION]
    raw = [f for f in raw if f.rule_id != agility.OBSERVATION]
    raw.extend(agility.aggregate(observations))

    findings, dropped = filter_findings(_dedup(raw), config, baseline)
    findings = sort_findings(findings)
    score, grade = score_findings(findings, hygiene=config.hygiene)
    if walker.skipped_large:
        warnings.append(f"skipped {walker.skipped_large} file(s) larger than max_file_size")
    return ScanResult(
        scanned_path=str(root),
        findings=findings,
        files_scanned=len(files),
        duration_s=time.perf_counter() - start,
        score=score,
        grade=grade,
        suppressed=suppressed + dropped,
        warnings=warnings,
    )
