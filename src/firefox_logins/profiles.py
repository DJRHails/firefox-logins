"""Discovery of Firefox profiles from ``profiles.ini``."""

from __future__ import annotations

import configparser
import os
import sys
from dataclasses import dataclass
from pathlib import Path

__all__ = ["Profile", "default_profile", "find_profiles", "firefox_root"]

_ROOTS = {
    "darwin": "~/Library/Application Support/Firefox",
    "linux": "~/.mozilla/firefox",
}


@dataclass(frozen=True)
class Profile:
    """A Firefox profile on disk.

    Attributes:
        name: The profile's name as shown in ``about:profiles``.
        path: Absolute path to the profile directory.
        is_default: Whether ``profiles.ini`` marks this as the default.
    """

    name: str
    path: Path
    is_default: bool = False

    @property
    def has_key_db(self) -> bool:
        """Whether this profile has the key database needed to seal secrets."""
        return (self.path / "key4.db").is_file()

    @property
    def logins_path(self) -> Path:
        """Path to this profile's ``logins.json``, whether or not it exists."""
        return self.path / "logins.json"


def firefox_root() -> Path:
    """Return the directory holding ``profiles.ini`` for the current user.

    Honours ``FIREFOX_ROOT`` when set.
    """
    override = os.environ.get("FIREFOX_ROOT")
    if override:
        return Path(override).expanduser()
    if sys.platform == "win32":
        appdata = os.environ.get("APPDATA", "~")
        return Path(appdata).expanduser() / "Mozilla" / "Firefox"
    key = "linux" if sys.platform.startswith("linux") else sys.platform
    return Path(_ROOTS.get(key, _ROOTS["linux"])).expanduser()


def find_profiles(root: Path | None = None) -> list[Profile]:
    """List every profile declared in ``profiles.ini``.

    Args:
        root: Firefox root directory. Defaults to :func:`firefox_root`.

    Returns:
        Profiles in declaration order. Profiles whose directory is missing are
        skipped, since they cannot be opened.
    """
    base = Path(root).expanduser() if root else firefox_root()
    ini_path = base / "profiles.ini"
    if not ini_path.is_file():
        return []

    parser = configparser.ConfigParser()
    parser.read(ini_path)

    # An [InstallXXXX] section names the profile Firefox actually launches,
    # which is more reliable than the legacy Default=1 flag on a [ProfileN].
    installed = {
        section["Default"]
        for name, section in parser.items()
        if name.startswith("Install") and "Default" in section
    }

    profiles: list[Profile] = []
    for name, section in parser.items():
        if not name.startswith("Profile") or "Path" not in section:
            continue
        raw = section["Path"]
        path = base / raw if section.get("IsRelative", "1") == "1" else Path(raw)
        if not path.is_dir():
            continue
        profiles.append(
            Profile(
                name=section.get("Name", path.name),
                path=path,
                is_default=raw in installed or section.get("Default") == "1",
            )
        )
    return profiles


def default_profile(root: Path | None = None) -> Profile:
    """Return the profile Firefox would launch.

    Prefers the one an ``[Install…]`` section points at, then any profile
    flagged default, then the most recently used key database.

    Raises:
        FileNotFoundError: If no usable profile exists.
    """
    profiles = [p for p in find_profiles(root) if p.has_key_db]
    if not profiles:
        raise FileNotFoundError(f"no Firefox profile with a key4.db under {root or firefox_root()}")
    for profile in profiles:
        if profile.is_default:
            return profile
    return max(profiles, key=lambda p: (p.path / "key4.db").stat().st_mtime)
