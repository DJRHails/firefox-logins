"""Reading and writing a Firefox profile's saved logins."""

from __future__ import annotations

import json
import shutil
import subprocess
import time
import uuid
from collections.abc import Iterator
from dataclasses import dataclass, field

from firefox_logins.nss import DEFAULT_KEYID, NSSError, SecretDecoderRing, keyid_from_blob
from firefox_logins.profiles import Profile, default_profile

__all__ = ["Login", "LoginStore", "StoreError", "firefox_is_running"]

LOGINS_VERSION = 3


class StoreError(RuntimeError):
    """Raised when the login store cannot be read or safely written."""


def firefox_is_running() -> bool:
    """Whether a Firefox process is currently running.

    Firefox rewrites ``logins.json`` on exit, so a write made while it runs is
    silently discarded.
    """
    try:
        found = subprocess.run(["pgrep", "-x", "firefox"], capture_output=True, check=False)
    except (OSError, ValueError):  # pragma: no cover - platform without pgrep
        return False
    return found.returncode == 0


@dataclass
class Login:
    """One saved credential.

    Exactly one of ``form_submit_url`` and ``http_realm`` must be set: the first
    for form logins, the second for HTTP authentication. Firefox rejects entries
    that set both or neither.

    Attributes:
        hostname: Origin the credential belongs to, e.g. ``https://example.com``.
        username: Stored username. May be empty for password-only sites.
        password: Stored password.
        form_submit_url: Origin the login form submits to.
        http_realm: HTTP authentication realm.
        username_field: Name of the username input, if known.
        password_field: Name of the password input, if known.
        guid: Firefox's identifier. Generated when omitted.
        times_used: Use counter Firefox displays.
        time_created: Creation time in milliseconds since the Unix epoch.
    """

    hostname: str
    username: str
    password: str
    form_submit_url: str | None = None
    http_realm: str | None = None
    username_field: str = ""
    password_field: str = ""
    guid: str = ""
    times_used: int = 1
    time_created: int = 0
    _id: int | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if (self.form_submit_url is None) == (self.http_realm is None):
            raise ValueError(f"{self.hostname}: set exactly one of form_submit_url or http_realm")
        if not self.guid:
            self.guid = "{" + str(uuid.uuid4()) + "}"
        if not self.time_created:
            self.time_created = int(time.time() * 1000)

    @property
    def key(self) -> tuple[str, str]:
        """Identity used for de-duplication: origin plus username."""
        return (self.hostname, self.username)


class LoginStore:
    """A profile's ``logins.json``, decrypted on read and sealed on write.

    Open it as a context manager so NSS is shut down afterwards::

        with LoginStore.open() as store:
            for login in store:
                print(login.hostname, login.username)

    Args:
        profile: Profile to operate on. Defaults to the one Firefox launches.
        primary_password: The Primary Password, if the profile has one.
    """

    def __init__(self, profile: Profile | None = None, primary_password: str = "") -> None:
        self.profile = profile or default_profile()
        self.path = self.profile.logins_path
        self._raw = self._read_file()
        self._entries: list[dict] = self._raw.get("logins", [])
        self._sdr = SecretDecoderRing(self.profile.path, primary_password)
        # Sealing against the profile's own key id keeps new rows consistent
        # with whatever Firefox already wrote here.
        self._keyid = (
            keyid_from_blob(self._entries[0]["encryptedPassword"])
            if self._entries
            else DEFAULT_KEYID
        )
        self._sdr.selftest(self._keyid)
        self._added: list[Login] = []

    @classmethod
    def open(cls, profile: Profile | None = None, primary_password: str = "") -> LoginStore:
        """Open a profile's login store. Alias for the constructor."""
        return cls(profile, primary_password)

    def _read_file(self) -> dict:
        if not self.path.is_file():
            return {
                "nextId": 1,
                "logins": [],
                "potentiallyVulnerablePasswords": [],
                "version": LOGINS_VERSION,
            }
        try:
            return json.loads(self.path.read_text())
        except json.JSONDecodeError as exc:
            raise StoreError(f"{self.path} is not valid JSON: {exc}") from exc

    def __iter__(self) -> Iterator[Login]:
        """Yield every stored credential, decrypted."""
        for entry in self._entries:
            try:
                username = self._sdr.decrypt(entry["encryptedUsername"])
                password = self._sdr.decrypt(entry["encryptedPassword"])
            except NSSError:
                continue
            yield Login(
                hostname=entry.get("hostname", ""),
                username=username,
                password=password,
                form_submit_url=entry.get("formSubmitURL"),
                http_realm=entry.get("httpRealm") if entry.get("formSubmitURL") is None else None,
                username_field=entry.get("usernameField", ""),
                password_field=entry.get("passwordField", ""),
                guid=entry.get("guid", ""),
                times_used=entry.get("timesUsed", 1),
                time_created=entry.get("timeCreated", 0),
                _id=entry.get("id"),
            )

    def __len__(self) -> int:
        return len(self._entries)

    def keys(self) -> set[tuple[str, str]]:
        """Return the (origin, username) pairs already stored."""
        return {login.key for login in self}

    def add(self, login: Login, *, skip_existing: bool = True) -> bool:
        """Queue a credential for writing.

        Nothing touches disk until :meth:`save` is called.

        Args:
            login: The credential to add.
            skip_existing: Skip when the same origin and username is already
                stored, rather than creating a duplicate.

        Returns:
            True if the credential was queued.
        """
        if skip_existing and login.key in self.keys():
            return False
        self._added.append(login)
        return True

    def _serialise(self, login: Login, entry_id: int) -> dict:
        return {
            "id": entry_id,
            "hostname": login.hostname,
            "httpRealm": login.http_realm,
            "formSubmitURL": login.form_submit_url,
            "usernameField": login.username_field,
            "passwordField": login.password_field,
            "encryptedUsername": self._sdr.encrypt(login.username, self._keyid),
            "encryptedPassword": self._sdr.encrypt(login.password, self._keyid),
            "guid": login.guid,
            "encType": 1,
            "timeCreated": login.time_created,
            "timeLastUsed": login.time_created,
            "timePasswordChanged": login.time_created,
            "timesUsed": login.times_used,
            "syncCounter": 0,
            "everSynced": False,
            "encryptedUnknownFields": None,
        }

    def save(self, *, backup: bool = True, allow_running: bool = False) -> int:
        """Seal the queued credentials and write ``logins.json``.

        Every entry, existing and new, is decrypted again before the file is
        replaced. A file Firefox cannot read is worse than no change, so the
        write is abandoned if any entry fails.

        Args:
            backup: Copy the previous file to ``logins.json.bak`` first.
            allow_running: Write even if Firefox is running. Off by default,
                because Firefox overwrites the file on exit.

        Returns:
            The number of credentials written.

        Raises:
            StoreError: If Firefox is running, or verification fails.
        """
        if not allow_running and firefox_is_running():
            raise StoreError("Firefox is running — quit it first, or pass allow_running=True")

        next_id = max((e.get("id", 0) for e in self._entries), default=0) + 1
        written = 0
        for login in self._added:
            self._entries.append(self._serialise(login, next_id))
            next_id += 1
            written += 1

        for entry in self._entries:
            try:
                self._sdr.decrypt(entry["encryptedUsername"])
                self._sdr.decrypt(entry["encryptedPassword"])
            except NSSError as exc:
                raise StoreError(
                    f"refusing to write: {entry.get('hostname')} does not decrypt ({exc})"
                ) from exc

        if backup and self.path.is_file():
            shutil.copy2(self.path, self.path.with_suffix(".json.bak"))

        self._raw["logins"] = self._entries
        self._raw["nextId"] = next_id
        self._raw.setdefault("version", LOGINS_VERSION)
        self._raw.setdefault("potentiallyVulnerablePasswords", [])
        # Write beside the target then rename, so an interrupted write cannot
        # leave a half-file where the credentials used to be.
        staging = self.path.with_suffix(".json.writing")
        staging.write_text(json.dumps(self._raw))
        staging.replace(self.path)

        self._added.clear()
        return written

    def close(self) -> None:
        """Shut down the underlying NSS session."""
        self._sdr.close()

    def __enter__(self) -> LoginStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
