import tempfile
from pathlib import Path

from gate.config import Config


def make_config(root: Path, **overrides) -> Config:
    """A config rooted in a temp folder: fake home, project and state dir."""
    home = root / "home"
    project = root / "home" / "proj"
    state_dir = root / "state"
    for d in (home, project, state_dir):
        d.mkdir(parents=True, exist_ok=True)
    values = dict(
        policy="strict",
        state_dir=state_dir,
        project_dir=project,
        home=home,
        trusted_mcp=frozenset(),
        untrusted_paths=(),
        canaries=(),
    )
    values.update(overrides)
    return Config(**values)


class TempDirMixin:
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name).resolve()

    def tearDown(self):
        self._tmp.cleanup()
