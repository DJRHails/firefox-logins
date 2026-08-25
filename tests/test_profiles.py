"""Profile discovery from profiles.ini."""

from pathlib import Path

from firefox_logins.profiles import default_profile, find_profiles

INI = """\
[Profile0]
Name=default-release
IsRelative=1
Path=Profiles/abc.default-release

[Profile1]
Name=old
IsRelative=1
Path=Profiles/xyz.default

[Profile2]
Name=ghost
IsRelative=1
Path=Profiles/missing.profile

[General]
StartWithLastProfile=1
Version=2

[Install1234]
Default=Profiles/abc.default-release
Locked=1
"""


def _make_root(tmp_path: Path, with_key_db: tuple[str, ...] = ()) -> Path:
    (tmp_path / "profiles.ini").write_text(INI)
    for name in ("abc.default-release", "xyz.default"):
        directory = tmp_path / "Profiles" / name
        directory.mkdir(parents=True)
        if name in with_key_db:
            (directory / "key4.db").write_bytes(b"")
    return tmp_path


def test_lists_only_profiles_that_exist_on_disk(tmp_path: Path) -> None:
    profiles = find_profiles(_make_root(tmp_path))
    assert [p.name for p in profiles] == ["default-release", "old"]


def test_install_section_marks_the_default(tmp_path: Path) -> None:
    profiles = find_profiles(_make_root(tmp_path))
    assert [p.is_default for p in profiles] == [True, False]


def test_missing_ini_is_not_an_error(tmp_path: Path) -> None:
    assert find_profiles(tmp_path) == []


def test_default_profile_prefers_the_installed_one(tmp_path: Path) -> None:
    root = _make_root(tmp_path, with_key_db=("abc.default-release", "xyz.default"))
    assert default_profile(root).name == "default-release"


def test_default_profile_ignores_profiles_without_a_key_db(tmp_path: Path) -> None:
    root = _make_root(tmp_path, with_key_db=("xyz.default",))
    assert default_profile(root).name == "old"


def test_default_profile_raises_when_none_usable(tmp_path: Path) -> None:
    root = _make_root(tmp_path)
    try:
        default_profile(root)
    except FileNotFoundError as exc:
        assert "key4.db" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected FileNotFoundError")
