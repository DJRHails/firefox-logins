"""The Login value object's invariants."""

import pytest

from firefox_logins import Login


def test_form_login_is_accepted() -> None:
    login = Login(
        hostname="https://example.com",
        username="ada",
        password="hunter2",
        form_submit_url="https://example.com",
    )
    assert login.key == ("https://example.com", "ada")


def test_http_auth_login_is_accepted() -> None:
    login = Login(
        hostname="https://example.com",
        username="ada",
        password="hunter2",
        http_realm="Restricted",
    )
    assert login.http_realm == "Restricted"


@pytest.mark.parametrize(
    "kwargs",
    [
        {},  # neither
        {"form_submit_url": "https://example.com", "http_realm": "Restricted"},  # both
    ],
)
def test_rejects_ambiguous_form_and_realm(kwargs: dict) -> None:
    # Firefox silently ignores entries that set both or neither, so the value
    # object refuses to build one rather than writing a row that never appears.
    with pytest.raises(ValueError, match="exactly one"):
        Login(hostname="https://example.com", username="a", password="b", **kwargs)


def test_generates_a_guid_and_timestamp() -> None:
    login = Login(
        hostname="https://example.com",
        username="",
        password="b",
        form_submit_url="https://example.com",
    )
    assert login.guid.startswith("{") and login.guid.endswith("}")
    assert login.time_created > 0


def test_preserves_a_supplied_guid() -> None:
    login = Login(
        hostname="https://example.com",
        username="a",
        password="b",
        form_submit_url="https://example.com",
        guid="{fixed}",
    )
    assert login.guid == "{fixed}"


def test_empty_username_is_allowed() -> None:
    # Password-only sites are common and Firefox stores them with a blank user.
    login = Login(
        hostname="https://example.com",
        username="",
        password="b",
        form_submit_url="https://example.com",
    )
    assert login.key == ("https://example.com", "")
