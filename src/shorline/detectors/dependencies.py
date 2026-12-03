"""Manifest / lockfile parsing -> known crypto libraries. No network, no resolution."""

from __future__ import annotations

import fnmatch
import json
import re
import sys
from collections.abc import Iterable, Iterator
from typing import Any

from shorline.catalog import finding
from shorline.detectors.base import RelPath, decode
from shorline.models import Finding, Location, Severity
from shorline.rules import load_dependency_rules

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

# (ecosystem, package name, version or None)
Dep = tuple[str, str, str | None]

_REQ_LINE = re.compile(
    r"^\s*([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(?:(==|>=|~=|<=|>|<|!=)\s*([^\s;,#]+))?"
)


def _norm_py(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _requirements(text: str) -> Iterator[Dep]:
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith(("#", "-", "git+", "http")):
            continue
        m = _REQ_LINE.match(s)
        if m:
            yield ("pypi", _norm_py(m.group(1)), m.group(3))


def _pep508_names(items: Iterable[str]) -> Iterator[Dep]:
    for item in items:
        m = _REQ_LINE.match(str(item))
        if m:
            yield ("pypi", _norm_py(m.group(1)), m.group(3))


def _pyproject(text: str) -> Iterator[Dep]:
    data = tomllib.loads(text)
    proj = data.get("project", {})
    yield from _pep508_names(proj.get("dependencies", []) or [])
    for group in (proj.get("optional-dependencies", {}) or {}).values():
        yield from _pep508_names(group)
    for group in (data.get("dependency-groups", {}) or {}).values():
        yield from _pep508_names(x for x in group if isinstance(x, str))
    poetry = data.get("tool", {}).get("poetry", {})
    for key in ("dependencies", "dev-dependencies"):
        for name in poetry.get(key, {}) or {}:
            if name != "python":
                yield ("pypi", _norm_py(name), None)


def _toml_lock(text: str, eco: str) -> Iterator[Dep]:
    data = tomllib.loads(text)
    for pkg in data.get("package", []) or []:
        name = pkg.get("name")
        if name:
            yield (eco, _norm_py(name) if eco == "pypi" else name, pkg.get("version"))


def _pipfile_lock(text: str) -> Iterator[Dep]:
    data = json.loads(text)
    for section in ("default", "develop"):
        for name, info in (data.get(section) or {}).items():
            ver = info.get("version", "").lstrip("=") if isinstance(info, dict) else None
            yield ("pypi", _norm_py(name), ver or None)


def _package_json(text: str) -> Iterator[Dep]:
    data = json.loads(text)
    for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
        for name, ver in (data.get(key) or {}).items():
            yield ("npm", name, str(ver))


def _package_lock(text: str) -> Iterator[Dep]:
    data = json.loads(text)
    for path, info in (data.get("packages") or {}).items():
        if "node_modules/" in path:
            yield ("npm", path.rsplit("node_modules/", 1)[1], info.get("version"))
    for name, info in (data.get("dependencies") or {}).items():
        yield ("npm", name, info.get("version") if isinstance(info, dict) else None)


_YARN_KEY = re.compile(r'^"?(@?[^@\s"]+)@', re.MULTILINE)
_PNPM_KEY = re.compile(r"^\s+/?'?(@?[^@\s/'][^@\s']*(?:/[^@\s']+)?)@(\d[^:\s'(]*)", re.MULTILINE)


def _yarn_lock(text: str) -> Iterator[Dep]:
    for m in _YARN_KEY.finditer(text):
        yield ("npm", m.group(1), None)


def _pnpm_lock(text: str) -> Iterator[Dep]:
    for m in _PNPM_KEY.finditer(text):
        yield ("npm", m.group(1), m.group(2))


_GO_REQ = re.compile(
    r"^\s*(?:require\s+)?([a-zA-Z0-9.\-]+\.[a-z]+/[^\s]+)\s+(v[^\s]+)", re.MULTILINE
)


def _go_mod(text: str) -> Iterator[Dep]:
    for m in _GO_REQ.finditer(text):
        yield ("go", m.group(1), m.group(2))


def _go_sum(text: str) -> Iterator[Dep]:
    seen = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] not in seen:
            seen.add(parts[0])
            yield ("go", parts[0], parts[1].split("/")[0])


def _cargo_toml(text: str) -> Iterator[Dep]:
    data = tomllib.loads(text)
    tables: list[dict[str, Any]] = [
        data.get("dependencies", {}),
        data.get("dev-dependencies", {}),
        data.get("build-dependencies", {}),
    ]
    tables += [t.get("dependencies", {}) for t in (data.get("target", {}) or {}).values()]
    tables.append(data.get("workspace", {}).get("dependencies", {}))
    for table in tables:
        for name, spec in (table or {}).items():
            ver = (
                spec
                if isinstance(spec, str)
                else (spec.get("version") if isinstance(spec, dict) else None)
            )
            pkg = spec.get("package", name) if isinstance(spec, dict) else name
            yield ("cargo", pkg, ver)


_POM_DEP = re.compile(
    r"<dependency>.*?<groupId>\s*([^<\s]+)\s*</groupId>.*?<artifactId>\s*([^<\s]+)\s*</artifactId>"
    r"(?:.*?<version>\s*([^<\s]+)\s*</version>)?.*?</dependency>",
    re.DOTALL,
)
_GRADLE_DEP = re.compile(r"""['"]([\w.\-]+):([\w.\-]+)(?::([\w.\-]+))?['"]""")


def _pom(text: str) -> Iterator[Dep]:
    for m in _POM_DEP.finditer(text):
        yield ("maven", f"{m.group(1)}:{m.group(2)}", m.group(3))


def _gradle(text: str) -> Iterator[Dep]:
    for m in _GRADLE_DEP.finditer(text):
        yield ("maven", f"{m.group(1)}:{m.group(2)}", m.group(3))


_GEM_LOCK = re.compile(r"^    ([A-Za-z0-9_\-.]+) \(([^)]+)\)", re.MULTILINE)


def _gemfile_lock(text: str) -> Iterator[Dep]:
    for m in _GEM_LOCK.finditer(text):
        yield ("rubygems", m.group(1), m.group(2))


def _composer_lock(text: str) -> Iterator[Dep]:
    data = json.loads(text)
    for key in ("packages", "packages-dev"):
        for pkg in data.get(key) or []:
            yield ("packagist", pkg.get("name", ""), pkg.get("version"))


def _composer_json(text: str) -> Iterator[Dep]:
    data = json.loads(text)
    for key in ("require", "require-dev"):
        for name, ver in (data.get(key) or {}).items():
            yield ("packagist", name, ver)


_CSPROJ = re.compile(
    r'<PackageReference\s+Include="([^"]+)"(?:\s+Version="([^"]+)")?', re.IGNORECASE
)


def _csproj(text: str) -> Iterator[Dep]:
    for m in _CSPROJ.finditer(text):
        yield ("nuget", m.group(1), m.group(2))


def _parser_for(name: str):
    lower = name.lower()
    if re.fullmatch(r"requirements.*\.(txt|in)", lower):
        return _requirements
    table = {
        "pyproject.toml": _pyproject,
        "poetry.lock": lambda t: _toml_lock(t, "pypi"),
        "uv.lock": lambda t: _toml_lock(t, "pypi"),
        "pipfile.lock": _pipfile_lock,
        "package.json": _package_json,
        "package-lock.json": _package_lock,
        "npm-shrinkwrap.json": _package_lock,
        "yarn.lock": _yarn_lock,
        "pnpm-lock.yaml": _pnpm_lock,
        "go.mod": _go_mod,
        "go.sum": _go_sum,
        "cargo.toml": _cargo_toml,
        "cargo.lock": lambda t: _toml_lock(t, "cargo"),
        "pom.xml": _pom,
        "build.gradle": _gradle,
        "build.gradle.kts": _gradle,
        "gemfile.lock": _gemfile_lock,
        "composer.lock": _composer_lock,
        "composer.json": _composer_json,
    }
    if lower in table:
        return table[lower]
    if lower.endswith((".csproj", ".fsproj", ".vbproj")) or lower == "directory.packages.props":
        return _csproj
    return None


_GO_DIRECTIVE = re.compile(r"^go\s+(\d+)\.(\d+)", re.MULTILINE)


class DependenciesDetector:
    name = "dependencies"

    def __init__(self) -> None:
        self.rules = load_dependency_rules()
        self.globs = [(k, v) for k, v in self.rules.items() if "*" in k[1]]

    def applies_to(self, path: RelPath) -> bool:
        return _parser_for(path.name) is not None

    def _lookup(self, eco: str, name: str) -> dict[str, Any] | None:
        key = (eco, name.lower())
        if key in self.rules:
            return self.rules[key]
        for (geco, gpat), info in self.globs:
            if geco == eco and fnmatch.fnmatchcase(name.lower(), gpat.lower()):
                return info
        if eco == "go":
            # Module path prefix (e.g. major-version suffixes /v5).
            for (geco, gpat), info in self.rules.items():
                if geco == "go" and "*" not in gpat and name.lower().startswith(gpat + "/"):
                    return info
        return None

    def scan(self, path: RelPath, content: bytes) -> Iterable[Finding]:
        parser = _parser_for(path.name)
        if parser is None:
            return []
        text = decode(content)
        rel = path.as_posix()
        lines = text.splitlines()
        out: list[Finding] = []

        if path.name == "go.mod":
            m = _GO_DIRECTIVE.search(text)
            if m and (int(m.group(1)), int(m.group(2))) >= (1, 24):
                line = text.count("\n", 0, m.start()) + 1
                out.append(
                    finding(
                        "SL-GO-MOD-001",
                        self.name,
                        location=Location(rel, line, 1, lines[line - 1]),
                        title=f"Go {m.group(1)}.{m.group(2)} TLS defaults include X25519MLKEM768",
                    )
                )

        try:
            deps = list(parser(text))
        except (ValueError, KeyError, TypeError, AttributeError, tomllib.TOMLDecodeError):
            return out
        seen: set[str] = set()
        for eco, name, version in deps:
            info = self._lookup(eco, name)
            if info is None or name in seen:
                continue
            seen.add(name)
            line_no = next((i + 1 for i, ln in enumerate(lines) if name in ln), None)
            snippet = lines[line_no - 1] if line_no else name
            cat = info["category"]
            rule_id = {"quantum-vulnerable": "SL-DEP-001", "pq-ready": "SL-DEP-002"}.get(
                cat, "SL-DEP-003"
            )
            algos = "/".join(info.get("algorithms", [])) or "unknown"
            ver = f" {version}" if version else ""
            sev = Severity.LOW if rule_id == "SL-DEP-001" else Severity.INFO
            out.append(
                finding(
                    rule_id,
                    self.name,
                    location=Location(rel, line_no, 1 if line_no else None, snippet),
                    title=f"Dependency {name}{ver} ({algos})",
                    algorithm=algos,
                    severity=sev,
                    confidence="medium",
                    details={
                        "ecosystem": eco,
                        "package": name,
                        "version": version,
                        "note": info.get("note", ""),
                    },
                )
            )
        return out
