"""ctypes binding to Firefox's Network Security Services, for both directions.

Firefox seals each saved username and password with its Secret Decoder Ring,
keyed from ``key4.db`` in the profile. Reading those blobs from Python is
well-trodden; writing them is the same API in reverse, but needs four things
that the read-only references do not cover:

1. ``libnss3`` declares ``@rpath/libmozglue``, which the dynamic loader cannot
   resolve from a host process, so that dependency is loaded by absolute path
   first.
2. Firefox exports :c:func:`PK11SDR_EncryptWithMechanism` but *not* the older
   ``PK11SDR_Encrypt`` wrapper.
3. The mechanism must be ``CKM_AES_CBC``. The padded variants are rejected,
   because the Secret Decoder Ring applies PKCS#7 padding itself.
4. The key id must be non-empty. Prefer :func:`keyid_from_blob` over the
   built-in default so the profile's own key is used.
"""

from __future__ import annotations

import base64
import ctypes
import os
import sys
from pathlib import Path

__all__ = [
    "CKM_AES_CBC",
    "DEFAULT_KEYID",
    "NSSError",
    "SecretDecoderRing",
    "find_nss_dir",
    "keyid_from_blob",
]

# The one PKCS#11 mechanism PK11SDR accepts here. CKM_AES_CBC_PAD (0x1085) and
# both DES3 forms fail with SEC_ERROR_INVALID_ARGS.
CKM_AES_CBC = 0x00001082

# NSS's well-known Secret Decoder Ring key id.
DEFAULT_KEYID = bytes.fromhex("f8000000000000000000000000000001")

_SEC_ERROR_BASE = -0x2000
_NSS_ERRORS = {
    -8187: "SEC_ERROR_INVALID_ARGS",
    -8188: "SEC_ERROR_INVALID_ALGORITHM",
    -8190: "SEC_ERROR_BAD_DATA",
    -8174: "SEC_ERROR_BAD_DATABASE",
    -8127: "SEC_ERROR_NO_TOKEN",
}

_CANDIDATE_DIRS: dict[str, list[str]] = {
    "darwin": [
        "/Applications/Firefox.app/Contents/MacOS",
        "/Applications/Firefox Developer Edition.app/Contents/MacOS",
        "~/Applications/Firefox.app/Contents/MacOS",
    ],
    "linux": [
        "/usr/lib/firefox",
        "/usr/lib64/firefox",
        "/usr/lib/firefox-esr",
        "/opt/firefox",
        "/snap/firefox/current/usr/lib/firefox",
    ],
    "win32": [
        r"C:\Program Files\Mozilla Firefox",
        r"C:\Program Files (x86)\Mozilla Firefox",
    ],
}

_LIB_NAMES: dict[str, tuple[str, tuple[str, ...]]] = {
    "darwin": ("libnss3.dylib", ("libmozglue.dylib", "libnspr4.dylib")),
    "linux": ("libnss3.so", ("libmozglue.so", "libnspr4.so")),
    "win32": ("nss3.dll", ("mozglue.dll", "nspr4.dll")),
}


def _platform_key() -> str:
    """Normalise sys.platform onto a key both lookup tables define."""
    if sys.platform.startswith("linux"):
        return "linux"
    return sys.platform if sys.platform in _LIB_NAMES else "linux"


class NSSError(RuntimeError):
    """Raised when an NSS call fails or the library cannot be loaded."""


class SECItem(ctypes.Structure):
    """NSS's length-prefixed byte buffer."""

    _fields_ = (
        ("type", ctypes.c_uint),
        ("data", ctypes.c_void_p),
        ("len", ctypes.c_uint),
    )


def find_nss_dir() -> Path:
    """Locate the directory holding Firefox's NSS libraries.

    Returns:
        Path to the directory containing the platform's ``libnss3``.

    Raises:
        NSSError: If no Firefox installation can be found. Set
            ``FIREFOX_LIB_DIR`` to point at one explicitly.
    """
    override = os.environ.get("FIREFOX_LIB_DIR")
    if override:
        return Path(override).expanduser()

    platform = _platform_key()
    library = _LIB_NAMES[platform][0]
    for candidate in _CANDIDATE_DIRS.get(platform, []):
        path = Path(candidate).expanduser()
        if (path / library).is_file():
            return path
    raise NSSError(
        f"Could not find {library}. Install Firefox, or set FIREFOX_LIB_DIR to the "
        "directory containing it."
    )


def keyid_from_blob(encoded: str) -> bytes:
    """Extract the Secret Decoder Ring key id from an existing sealed value.

    The stored form is DER ``SEQUENCE { OCTET STRING keyid, AlgorithmIdentifier,
    OCTET STRING ciphertext }``. Only the leading octet string is needed, and it
    is always short-form, so a full DER parser would be overkill.

    Args:
        encoded: A base64 blob as found in ``logins.json``.

    Returns:
        The raw key id bytes.

    Raises:
        NSSError: If the blob does not have the expected layout.
    """
    raw = base64.b64decode(encoded)
    if len(raw) < 4 or raw[0] != 0x30 or raw[2] != 0x04:
        raise NSSError("unrecognised Secret Decoder Ring blob layout")
    return raw[4 : 4 + raw[3]]


class SecretDecoderRing:
    """Seals and unseals values against a Firefox profile's key database.

    Use as a context manager so NSS is always shut down::

        with SecretDecoderRing(profile) as sdr:
            secret = sdr.decrypt(blob)

    Args:
        profile: Path to the Firefox profile directory holding ``key4.db``.
        primary_password: The profile's Primary Password, if one is set.
        lib_dir: Override for the NSS library location.
    """

    def __init__(
        self,
        profile: Path | str,
        primary_password: str = "",
        lib_dir: Path | None = None,
    ) -> None:
        self.profile = Path(profile).expanduser()
        if not (self.profile / "key4.db").is_file():
            raise NSSError(f"no key4.db in {self.profile}")
        self._lib_dir = Path(lib_dir) if lib_dir else find_nss_dir()
        self._slot: int | None = None
        self._load()
        self._start(primary_password)

    def _load(self) -> None:
        main, deps = _LIB_NAMES[_platform_key()]
        previous = Path.cwd()
        # NSS resolves siblings relative to the loader's working directory, and
        # dlopens softokn/freebl during init, so stay inside the bundle.
        os.chdir(self._lib_dir)
        try:
            for dep in deps:
                if (self._lib_dir / dep).is_file():
                    ctypes.CDLL(str(self._lib_dir / dep), mode=ctypes.RTLD_GLOBAL)
            self._lib = ctypes.CDLL(str(self._lib_dir / main), mode=ctypes.RTLD_GLOBAL)
            self._declare()
        except OSError as exc:
            os.chdir(previous)
            raise NSSError(f"could not load {main} from {self._lib_dir}: {exc}") from exc
        else:
            os.chdir(previous)

    def _declare(self) -> None:
        item = ctypes.POINTER(SECItem)
        lib = self._lib
        lib.NSS_Init.argtypes = [ctypes.c_char_p]
        lib.NSS_Init.restype = ctypes.c_int
        lib.NSS_Shutdown.restype = ctypes.c_int
        lib.PK11_GetInternalKeySlot.restype = ctypes.c_void_p
        lib.PK11_FreeSlot.argtypes = [ctypes.c_void_p]
        lib.PK11_CheckUserPassword.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.PK11_CheckUserPassword.restype = ctypes.c_int
        lib.PK11SDR_EncryptWithMechanism.argtypes = [
            ctypes.c_void_p,
            item,
            ctypes.c_ulong,
            item,
            item,
            ctypes.c_void_p,
        ]
        lib.PK11SDR_EncryptWithMechanism.restype = ctypes.c_int
        lib.PK11SDR_Decrypt.argtypes = [item, item, ctypes.c_void_p]
        lib.PK11SDR_Decrypt.restype = ctypes.c_int
        lib.SECITEM_ZfreeItem.argtypes = [item, ctypes.c_int]
        lib.PORT_GetError.restype = ctypes.c_int

    def _start(self, primary_password: str) -> None:
        previous = Path.cwd()
        os.chdir(self._lib_dir)
        try:
            # "sql:" selects the key4.db backend rather than legacy key3.db.
            if self._lib.NSS_Init(f"sql:{self.profile}".encode()) != 0:
                raise NSSError(f"NSS_Init failed on {self.profile} ({self._last_error()})")
        finally:
            os.chdir(previous)

        self._slot = self._lib.PK11_GetInternalKeySlot()
        if not self._slot:
            raise NSSError("no internal key slot")
        if self._lib.PK11_CheckUserPassword(self._slot, primary_password.encode()) != 0:
            self.close()
            raise NSSError(
                "could not unlock the key slot — a Primary Password is set and the "
                "supplied one was wrong"
            )

    def _last_error(self) -> str:
        code = self._lib.PORT_GetError()
        return _NSS_ERRORS.get(code, f"NSS error {code}")

    def encrypt(self, value: str, keyid: bytes = DEFAULT_KEYID) -> str:
        """Seal a value into the base64 form ``logins.json`` stores.

        Args:
            value: Plaintext to seal.
            keyid: Secret Decoder Ring key id. Pass the profile's own, via
                :func:`keyid_from_blob`, when it already holds a login.

        Returns:
            The base64-encoded sealed blob.
        """
        raw = value.encode("utf-8")
        buf = ctypes.create_string_buffer(raw, len(raw))
        kid = ctypes.create_string_buffer(keyid, len(keyid))
        key_item = SECItem(0, ctypes.cast(kid, ctypes.c_void_p), len(keyid))
        data = SECItem(0, ctypes.cast(buf, ctypes.c_void_p), len(raw))
        out = SECItem(0, None, 0)
        status = self._lib.PK11SDR_EncryptWithMechanism(
            self._slot, key_item, CKM_AES_CBC, data, out, None
        )
        if status != 0:
            raise NSSError(f"PK11SDR_EncryptWithMechanism failed ({self._last_error()})")
        try:
            return base64.b64encode(ctypes.string_at(out.data, out.len)).decode("ascii")
        finally:
            self._lib.SECITEM_ZfreeItem(out, 0)

    def decrypt(self, blob: str) -> str:
        """Unseal a base64 blob from ``logins.json``.

        Args:
            blob: The base64-encoded sealed value.

        Returns:
            The recovered plaintext.
        """
        raw = base64.b64decode(blob)
        buf = ctypes.create_string_buffer(raw, len(raw))
        data = SECItem(0, ctypes.cast(buf, ctypes.c_void_p), len(raw))
        out = SECItem(0, None, 0)
        if self._lib.PK11SDR_Decrypt(data, out, None) != 0:
            raise NSSError(f"PK11SDR_Decrypt failed ({self._last_error()})")
        try:
            return ctypes.string_at(out.data, out.len).decode("utf-8")
        finally:
            self._lib.SECITEM_ZfreeItem(out, 0)

    def selftest(self, keyid: bytes = DEFAULT_KEYID) -> None:
        """Check that a value survives a seal then unseal.

        Call this before writing anything: a mismatch means the mechanism or key
        id is wrong, and writing would produce a file Firefox cannot read.

        Raises:
            NSSError: If the round trip does not reproduce the input.
        """
        probe = "firefox-logins round-trip probe \u2713 \u00e9\u00fc"
        if self.decrypt(self.encrypt(probe, keyid)) != probe:
            raise NSSError("round trip mismatch — refusing to treat this key as usable")

    def close(self) -> None:
        """Release the key slot and shut NSS down."""
        if self._slot:
            self._lib.PK11_FreeSlot(self._slot)
            self._slot = None
        self._lib.NSS_Shutdown()

    def __enter__(self) -> SecretDecoderRing:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
