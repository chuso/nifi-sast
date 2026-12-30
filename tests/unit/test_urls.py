import pytest

from nifi_sast.urls import has_password, is_loopback, redact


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


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost",
        "http://LOCALHOST:8080/path",
        "http://localhost?query=1",
        "http://localhost:${port}/path",
        "http://user:${password}@localhost/path",
        "http://127.0.0.1:8080",
        "http://127.0.1.1/path",
        "http://[::1]:8080/path",
    ],
)
def test_recognises_the_same_machine(url: str) -> None:
    assert is_loopback(url)


@pytest.mark.parametrize(
    "url",
    [
        "http://localhost.example.invalid/path",
        "http://localhost@example.invalid/path",
        "http://localhost:80@example.invalid/path",
        "http://localhost${suffix}/path",
        "http://127.0.0.1.example.invalid",
        "http://example.invalid/http://localhost",
        "http://example.invalid?next=localhost",
        "http://host.docker.internal:8080",
        "http://0.0.0.0:8080",
        "http://${host}/path",
    ],
)
def test_other_hosts_are_not_the_same_machine(url: str) -> None:
    assert not is_loopback(url)
