"""Pure-Python parts of the NSS layer, exercised without a Firefox install."""

import base64

import pytest

from firefox_logins.nss import DEFAULT_KEYID, NSSError, find_nss_dir, keyid_from_blob


def _blob(keyid: bytes) -> str:
    """Build a minimal DER SEQUENCE { OCTET STRING keyid, ... } and base64 it."""
    body = bytes([0x04, len(keyid)]) + keyid + b"\x30\x00\x04\x00"
    return base64.b64encode(bytes([0x30, len(body)]) + body).decode("ascii")


def test_extracts_the_default_key_id() -> None:
    assert keyid_from_blob(_blob(DEFAULT_KEYID)) == DEFAULT_KEYID


def test_extracts_a_non_default_key_id() -> None:
    custom = bytes(range(16))
    assert keyid_from_blob(_blob(custom)) == custom


def test_matches_a_real_firefox_blob_prefix() -> None:
    # A genuine logins.json value begins MDIEEPgAAAA…, i.e. SEQUENCE then a
    # 16-byte OCTET STRING holding NSS's well-known key id.
    assert keyid_from_blob("MDIEEPgAAAAAAAAAAAAAAAAAAAEwAAQA") == DEFAULT_KEYID


@pytest.mark.parametrize(
    "blob",
    [
        base64.b64encode(b"\x02\x04\x00").decode(),  # not a SEQUENCE
        base64.b64encode(b"\x30\x04\x02\x02ab").decode(),  # inner is not an OCTET STRING
        base64.b64encode(b"\x30").decode(),  # truncated
    ],
)
def test_rejects_blobs_that_are_not_sdr_values(blob: str) -> None:
    with pytest.raises(NSSError):
        keyid_from_blob(blob)


def test_find_nss_dir_honours_an_override(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("FIREFOX_LIB_DIR", str(tmp_path))
    assert find_nss_dir() == tmp_path
