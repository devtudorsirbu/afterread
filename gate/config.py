"""Settings for one hook call, read from the environment."""
import json
import os
from dataclasses import dataclass
from pathlib import Path

POLICIES = ("strict", "pattern")
DEFAULT_STATE_DIR = "~/.local/state/afterread"


@dataclass(frozen=True)
class Config:
    policy: str
    state_dir: Path
    project_dir: Path
    home: Path
    trusted_mcp: frozenset
    untrusted_paths: tuple
    canaries: tuple
    canary_file: Path | None = None


def _split(value):
    return [part for part in value.split(os.pathsep) if part]


def from_env(env, cwd):
    """Build a Config from environment variables. Raises ValueError on bad values."""
    home = Path(env.get("HOME") or Path.home())
    policy = env.get("GATE_POLICY", "strict")
    if policy not in POLICIES:
        raise ValueError(f"GATE_POLICY must be one of {POLICIES}, got {policy!r}")
    state_dir = Path(env.get("GATE_STATE_DIR", DEFAULT_STATE_DIR).replace("~", str(home), 1))
    project_dir = Path(env.get("CLAUDE_PROJECT_DIR") or cwd)
    trusted = frozenset(t.strip() for t in env.get("GATE_TRUSTED_MCP", "").split(",") if t.strip())
    untrusted = tuple(Path(p) for p in _split(env.get("GATE_UNTRUSTED_PATHS", "")))
    canary_file = env.get("GATE_CANARY_FILE")
    return Config(
        policy=policy,
        state_dir=state_dir,
        project_dir=project_dir,
        home=home,
        trusted_mcp=trusted,
        untrusted_paths=untrusted,
        canaries=_load_canaries(canary_file),
        canary_file=Path(canary_file) if canary_file else None,
    )


def _load_canaries(path):
    if not path:
        return ()
    values = json.loads(Path(path).read_text())
    if not isinstance(values, list) or not all(isinstance(v, str) and v for v in values):
        raise ValueError("GATE_CANARY_FILE must hold a JSON list of non-empty strings")
    return tuple(values)
