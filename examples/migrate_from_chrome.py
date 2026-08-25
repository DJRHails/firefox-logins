"""Copy saved passwords out of Chrome and into Firefox.

Chrome seals each password with an AES key derived from a per-application
secret in the macOS login Keychain; Firefox seals them with NSS. There is no
shared format, so each credential is unsealed on one side and re-sealed on the
other.

Quit both browsers first, then:

    uv run --with cryptography examples/migrate_from_chrome.py --dry-run
    uv run --with cryptography examples/migrate_from_chrome.py --apply
"""

import argparse
import shutil
import sqlite3
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.hashes import SHA1
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

from firefox_logins import Login, LoginStore

CHROME = Path.home() / "Library/Application Support/Google/Chrome"
PREFIX = b"v10"


def chrome_key() -> bytes:
    """Derive Chrome's AES key from its Keychain secret."""
    secret = (
        subprocess.run(
            ["security", "find-generic-password", "-w", "-s", "Chrome Safe Storage"],
            capture_output=True,
            text=True,
            check=True,
        )
        .stdout.strip()
        .encode()
    )
    return PBKDF2HMAC(algorithm=SHA1(), length=16, salt=b"saltysalt", iterations=1003).derive(
        secret
    )


def unseal(blob: bytes, key: bytes) -> str:
    decryptor = Cipher(algorithms.AES(key), modes.CBC(b" " * 16)).decryptor()
    plain = decryptor.update(blob[len(PREFIX) :]) + decryptor.finalize()
    padding = plain[-1]
    if not (1 <= padding <= 16 and plain[-padding:] == bytes([padding]) * padding):
        raise ValueError("bad padding")
    return plain[:-padding].decode("utf-8")


def origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme}://{parts.netloc}" if parts.scheme and parts.netloc else url


def chrome_logins(profile: Path, key: bytes) -> list[Login]:
    database = profile / "Login Data"
    if not database.is_file():
        return []
    with tempfile.NamedTemporaryFile(suffix=".db") as copy:
        # Chrome holds a lock on the live file even when closed cleanly.
        shutil.copy2(database, copy.name)
        connection = sqlite3.connect(f"file:{copy.name}?mode=ro", uri=True)
        rows = connection.execute(
            "SELECT origin_url, action_url, username_element, password_element, "
            "username_value, CAST(password_value AS BLOB), signon_realm, scheme, "
            "blacklisted_by_user FROM logins"
        ).fetchall()
        connection.close()

    found = []
    for url, action, user_field, pass_field, user, blob, realm, scheme, blocked in rows:
        if blocked or not isinstance(blob, bytes) or not blob.startswith(PREFIX):
            continue
        try:
            password = unseal(blob, key)
        except ValueError:
            continue
        if not password:
            continue
        is_form = scheme == 0
        found.append(
            Login(
                hostname=origin(url),
                username=user or "",
                password=password,
                form_submit_url=origin(action) if is_form else None,
                http_realm=None if is_form else (realm or origin(url)),
                username_field=user_field or "",
                password_field=pass_field or "",
            )
        )
    return found


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="write to Firefox")
    parser.add_argument("--chrome-profile", default="Default", help="Chrome profile directory name")
    args = parser.parse_args()

    candidates = chrome_logins(CHROME / args.chrome_profile, chrome_key())
    print(f"chrome credentials readable: {len(candidates)}")

    with LoginStore.open() as store:
        print(f"firefox profile: {store.profile.name} ({len(store)} existing)")
        queued = sum(store.add(login) for login in candidates)
        print(f"new: {queued}, already present: {len(candidates) - queued}")
        if not args.apply:
            print("\n(dry run — rerun with --apply)")
            return
        written = store.save()
        print(f"written: {written}. Backup at logins.json.bak")


if __name__ == "__main__":
    main()
