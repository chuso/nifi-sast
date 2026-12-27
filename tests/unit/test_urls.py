import pytest

from nifi_sast.urls import has_password, redact


@pytest.mark.parametrize(
    "text",
    [
        "https://user:Verano2026@host/path",
        "mongodb://user:Verano2026@host:27017/db",
        "redis://:Verano2026@host",
        "jdbc:mysql://user:Verano2026@host/db",
        "https://user:Verano2026@#{host}/path",
        'def url = "https://user:Verano2026@host"',
        "https://user:${a}@host and https://user:Verano2026@host",
    ],
)
def test_finds_passwords(text: str) -> None:
    assert has_password(text)


@pytest.mark.parametrize(
    "text",
    [
        "https://host:8443/path",
        "https://user@host/path",
        "https://host/path?time=10:30&mail=user@example.invalid",
        "https://user:${db.password}@host",
        "https://user:#{password}@host",
        "https://$user:$password@host",
        "https://user:<password>@host",
        "https://user:****@host",
        "user:password@host",
    ],
)
def test_ignores_text_without_a_literal_password(text: str) -> None:
    assert not has_password(text)


def test_redacts_passwords_and_queries() -> None:
    assert redact("http://user:Verano2026@host/a?token=abc") == "http://user:***@host/a?***"
    assert redact("http://host:80/a") == "http://host:80/a"


def test_long_text_without_urls_is_fast() -> None:
    assert not has_password("a" * 1_000_000)
