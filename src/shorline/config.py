"""Load ``.shorline.toml`` / ``[tool.shorline]`` and baseline files."""

from __future__ import annotations

import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

if sys.version_info >= (3, 11):
    import tomllib
else:  # pragma: no cover
    import tomli as tomllib

DEFAULT_MAX_FILE_SIZE = 2 * 1024 * 1024


class ConfigError(ValueError):
    pass


def parse_size(value: str | int) -> int:
    if isinstance(value, int):
        return value
    m = re.fullmatch(r"\s*(\d+(?:\.\d+)?)\s*([KMG]?B?)?\s*", value, re.IGNORECASE)
    if not m:
        raise ConfigError(f"invalid size: {value!r}")
    num = float(m.group(1))
    unit = (m.group(2) or "").upper().rstrip("B")
    mult = {"": 1, "K": 1024, "M": 1024**2, "G": 1024**3}[unit]
    return int(num * mult)


@dataclass
class Config:
    fail_on: str = "none"
    hygiene: bool = False
    show_all: bool = False
    exclude: list[str] = field(default_factory=list)
    disable_rules: list[str] = field(default_factory=list)
    max_file_size: int = DEFAULT_MAX_FILE_SIZE
    baseline_file: str | None = None
    jobs: int | None = None

    @classmethod
    def from_mapping(cls, data: dict[str, Any]) -> Config:
        cfg = cls()
        if "fail_on" in data:
            cfg.fail_on = str(data["fail_on"]).lower()
        if "hygiene" in data:
            cfg.hygiene = bool(data["hygiene"])
        if "exclude" in data:
            cfg.exclude = [str(x) for x in data["exclude"]]
        if "disable_rules" in data:
            cfg.disable_rules = [str(x) for x in data["disable_rules"]]
        if "max_file_size" in data:
            cfg.max_file_size = parse_size(data["max_file_size"])
        baseline = data.get("baseline")
        if isinstance(baseline, dict) and "file" in baseline:
            cfg.baseline_file = str(baseline["file"])
        return cfg


def load_config(root: Path) -> Config:
    """Find config for a scan root. ``.shorline.toml`` wins over ``pyproject.toml``."""
    base = root if root.is_dir() else root.parent
    toml_path = base / ".shorline.toml"
    try:
        if toml_path.is_file():
            return Config.from_mapping(tomllib.loads(toml_path.read_text("utf-8")))
        pyproject = base / "pyproject.toml"
        if pyproject.is_file():
            data = tomllib.loads(pyproject.read_text("utf-8"))
            section = data.get("tool", {}).get("shorline")
            if isinstance(section, dict):
                return Config.from_mapping(section)
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"could not parse config: {exc}") from exc
    return Config()


def load_baseline(path: Path) -> set[str]:
    if not path.is_file():
        return set()
    try:
        data = json.loads(path.read_text("utf-8"))
    except json.JSONDecodeError as exc:
        raise ConfigError(f"invalid baseline file {path}: {exc}") from exc
    items = data.get("fingerprints", []) if isinstance(data, dict) else data
    return {str(x["fingerprint"] if isinstance(x, dict) else x) for x in items}
