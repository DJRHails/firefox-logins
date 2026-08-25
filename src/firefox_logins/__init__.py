"""firefox-logins — read and write Firefox saved passwords via NSS.

Firefox seals each saved credential with its Secret Decoder Ring, keyed from
``key4.db``. This package drives Firefox's own NSS through ctypes, so values are
sealed exactly as Firefox seals them — which makes writing new credentials
possible, not just reading existing ones.

There are no runtime dependencies: the crypto comes from the Firefox
installation already on the machine.

Public modules:
- :mod:`firefox_logins.profiles` — discovering profiles from ``profiles.ini``
- :mod:`firefox_logins.store` — reading and writing ``logins.json``
- :mod:`firefox_logins.nss` — the low-level Secret Decoder Ring binding

Example:
    >>> from firefox_logins import LoginStore
    >>> with LoginStore.open() as store:
    ...     for login in store:
    ...         print(login.hostname, login.username)
"""

from firefox_logins.nss import (
    DEFAULT_KEYID,
    NSSError,
    SecretDecoderRing,
    find_nss_dir,
    keyid_from_blob,
)
from firefox_logins.profiles import Profile, default_profile, find_profiles, firefox_root
from firefox_logins.store import Login, LoginStore, StoreError, firefox_is_running

__version__ = "0.1.0"

__all__ = [
    "DEFAULT_KEYID",
    "Login",
    "LoginStore",
    "NSSError",
    "Profile",
    "SecretDecoderRing",
    "StoreError",
    "default_profile",
    "find_nss_dir",
    "find_profiles",
    "firefox_is_running",
    "firefox_root",
    "keyid_from_blob",
]
