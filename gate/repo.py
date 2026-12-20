"""Is a folder part of the project's own git repository?

Git obeys the config of the repository it finds, and that config can name a program to run. A
folder with a HEAD file can be a repository too, so ordinary file writes are enough to make one.
"""
import os
from pathlib import Path


def _root(folder):
    """(kind, folder) of the repository git would find from here, or (None, None)."""
    for place in (Path(folder), *Path(folder).parents):
        if os.path.lexists(place / ".git"):
            return "own", place
        if os.path.lexists(place / "HEAD"):
            return "bare", place
    return None, None


def is_projects_own(folder, project):
    kind, place = _root(os.path.realpath(folder))
    return kind is None or (kind, place) == ("own", _root(os.path.realpath(project))[1])
