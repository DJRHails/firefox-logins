"""End-to-end checks against a real Firefox install and profile.

These are the only tests that prove the write path works, since sealing depends
on NSS behaviour that cannot be faked. They run against a *copy* of the key
database so a live profile is never touched.
"""

import json
import shutil
from pathlib import Path

import pytest

from firefox_logins import Login, LoginStore, NSSError, Profile, SecretDecoderRing
from firefox_logins.profiles import default_profile

pytestmark = pytest.mark.requires_firefox


@pytest.fixture
def sandbox(tmp_path: Path) -> Profile:
    """A throwaway profile carrying a copy of the real key database."""
    try:
        source = default_profile()
    except FileNotFoundError:
        pytest.skip("no Firefox profile on this machine")
    for name in ("key4.db", "cert9.db", "pkcs11.txt", "logins.json"):
        if (source.path / name).is_file():
            shutil.copy2(source.path / name, tmp_path / name)
    return Profile(name="sandbox", path=tmp_path)


def test_seal_unseal_round_trip(sandbox: Profile) -> None:
    with SecretDecoderRing(sandbox.path) as sdr:
        sdr.selftest()
        assert sdr.decrypt(sdr.encrypt("hunter2")) == "hunter2"


def test_round_trip_preserves_unicode_and_empty(sandbox: Profile) -> None:
    with SecretDecoderRing(sandbox.path) as sdr:
        for value in ("", "pässwörd ✓", "x" * 500):
            assert sdr.decrypt(sdr.encrypt(value)) == value


def test_add_then_read_back(sandbox: Profile) -> None:
    with LoginStore.open(sandbox) as store:
        before = len(store)
        assert store.add(
            Login(
                hostname="https://roundtrip.test",
                username="ada",
                password="hunter2",
                form_submit_url="https://roundtrip.test",
            )
        )
        assert store.save(allow_running=True) == 1

    with LoginStore.open(sandbox) as store:
        assert len(store) == before + 1
        found = [x for x in store if x.hostname == "https://roundtrip.test"]
        assert len(found) == 1
        assert (found[0].username, found[0].password) == ("ada", "hunter2")


def test_existing_entries_survive_a_write(sandbox: Profile) -> None:
    with LoginStore.open(sandbox) as store:
        original = {(x.hostname, x.username) for x in store}
    with LoginStore.open(sandbox) as store:
        store.add(
            Login(
                hostname="https://new.test",
                username="u",
                password="p",
                form_submit_url="https://new.test",
            )
        )
        store.save(allow_running=True)
    with LoginStore.open(sandbox) as store:
        assert original <= {(x.hostname, x.username) for x in store}


def test_duplicates_are_skipped(sandbox: Profile) -> None:
    login = Login(
        hostname="https://dupe.test",
        username="ada",
        password="p",
        form_submit_url="https://dupe.test",
    )
    with LoginStore.open(sandbox) as store:
        store.add(login)
        store.save(allow_running=True)
    with LoginStore.open(sandbox) as store:
        assert store.add(login) is False
        assert store.save(allow_running=True) == 0


def test_backup_is_written(sandbox: Profile) -> None:
    with LoginStore.open(sandbox) as store:
        store.add(
            Login(
                hostname="https://backup.test",
                username="u",
                password="p",
                form_submit_url="https://backup.test",
            )
        )
        store.save(allow_running=True)
    assert (sandbox.path / "logins.json.bak").is_file()


def test_corrupt_entry_blocks_the_write(sandbox: Profile) -> None:
    # A row that cannot be decrypted must abort the save, so a file Firefox
    # cannot read is never put in place of a working one.
    store = LoginStore.open(sandbox)
    store._entries.append(
        {
            "id": 9999,
            "hostname": "https://broken.test",
            "encryptedUsername": "bm90LWEtYmxvYg==",
            "encryptedPassword": "bm90LWEtYmxvYg==",
        }
    )
    with pytest.raises(Exception, match="refusing to write|does not decrypt"):
        store.save(allow_running=True)
    store.close()


def test_wrong_primary_password_is_refused(sandbox: Profile) -> None:
    with pytest.raises(NSSError, match="unlock"):
        SecretDecoderRing(sandbox.path, primary_password="definitely-not-it")


def test_writes_valid_json(sandbox: Profile) -> None:
    with LoginStore.open(sandbox) as store:
        store.add(
            Login(
                hostname="https://json.test",
                username="u",
                password="p",
                form_submit_url="https://json.test",
            )
        )
        store.save(allow_running=True)
    data = json.loads((sandbox.path / "logins.json").read_text())
    assert data["version"] == 3
    assert all("encryptedPassword" in entry for entry in data["logins"])
