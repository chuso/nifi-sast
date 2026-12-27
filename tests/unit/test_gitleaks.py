import hashlib

import pytest

from nifi_sast.gitleaks import (
    CONFIG_FILE,
    Allowlist,
    Pattern,
    PatternSet,
    load_patterns,
    shannon_entropy,
)

# SHA-256 of config/gitleaks.toml in Gitleaks 8.30.1.
CONFIG_SHA256 = "e163e53b9e7e8a8511e77271e2b323ed057759542a6d988258afe3a1fa329caf"
RANDOM = "tR7vQ2mZx9Lp4KwB"


def pattern(**fields: object) -> Pattern:
    base: dict[str, object] = {"id": "p", "description": "d", "keywords": ["key"]}
    return Pattern.model_validate(base | {"regex": r"key=(\S+)"} | fields)


def search(text: str, *allowlists: Allowlist, **fields: object) -> str | None:
    return PatternSet([pattern(**fields)], allowlists).search(text)


class TestPackagedPatterns:
    def test_file_is_an_exact_copy(self) -> None:
        digest = hashlib.sha256(CONFIG_FILE.read_bytes()).hexdigest()

        assert digest == CONFIG_SHA256, "See src/nifi_sast/data/gitleaks/README.md"

    def test_every_pattern_compiles(self) -> None:
        patterns = load_patterns()

        # 222 rules, without the one that only has a path and four for other kinds of file.
        assert len(patterns) == 217
        patterns.compile_all()

    @pytest.mark.parametrize(
        "text",
        [
            f'erp_password = "{RANDOM}"',
            f"curl -H 'Authorization: Bearer {RANDOM}' https://erp.example.invalid",
        ],
    )
    def test_detects_credentials(self, text: str) -> None:
        assert load_patterns().search(text) is not None

    @pytest.mark.parametrize(
        "text",
        [
            RANDOM,
            'partition_key = "customer_identifier"',
            'erp_password = "#{other}"',
            'erp_password = "${other}"',
            f'checksum = "{hashlib.sha256(b"x").hexdigest()}"',
            "",
        ],
    )
    def test_ignores_other_values(self, text: str) -> None:
        assert load_patterns().search(text) is None

    def test_prefers_a_specific_pattern_to_the_generic_one(self) -> None:
        text = f"api_key = curl -u orders:{RANDOM} https://erp.example.invalid"

        assert load_patterns().search(text) == "curl-auth-user"


class TestMatching:
    def test_returns_the_identifier(self) -> None:
        assert search("key=abc") == "p"

    def test_needs_a_keyword_in_any_case(self) -> None:
        assert search("KEY=abc", regex="(?i)key=(.+)") == "p"
        assert search("key=abc", keywords=["other"]) is None

    def test_entropy_must_be_above_the_threshold(self) -> None:
        assert search("key=aaaa", entropy=1.0) is None
        assert search("key=abcd", entropy=1.0) == "p"
        assert search("key=abcd", entropy=2.0) is None

    def test_entropy_is_measured_on_the_secret_group(self) -> None:
        regex = r"key=(\w+):(\w+)"

        assert search("key=abcd:aaaa", regex=regex, secretGroup=2, entropy=1.0) is None
        assert search("key=abcd:aaaa", regex=regex, entropy=1.0) == "p"

    def test_later_matches_are_checked(self) -> None:
        assert search("key=aaaa key=abcd", entropy=1.0) == "p"


class TestAllowlists:
    def test_regex_on_the_secret(self) -> None:
        assert search("key=abcEXAMPLE", Allowlist(regexes=["EXAMPLE$"])) is None

    def test_stopwords_ignore_case(self) -> None:
        assert search("key=myExample1", Allowlist(stopwords=["example"])) is None

    @pytest.mark.parametrize(("target", "allowed"), [("secret", False), ("line", True)])
    def test_regex_on_the_line(self, target: str, allowed: bool) -> None:
        allowlist = Allowlist.model_validate({"regexes": ["^import"], "regexTarget": target})

        assert (search("x\nimport key=abc\ny", allowlist) is None) is allowed

    def test_regex_on_the_match(self) -> None:
        allowlist = Allowlist.model_validate({"regexes": ["^key="], "regexTarget": "match"})

        assert search("key=abc", allowlist) is None

    def test_all_conditions_must_hold_with_and(self) -> None:
        allowlist = Allowlist(condition="AND", regexes=["abc"], stopwords=["zzz"])

        assert search("key=abc", allowlist) == "p"
        assert search("key=abczzz", allowlist) is None

    def test_paths_never_match(self) -> None:
        allowlist = Allowlist(condition="AND", regexes=["abc"], paths=[".*"])

        assert search("key=abc", allowlist) == "p"

    def test_allowlists_of_the_pattern(self) -> None:
        assert search("key=abc", allowlists=[{"stopwords": ["abc"]}]) is None


def test_shannon_entropy() -> None:
    assert shannon_entropy("") == 0
    assert shannon_entropy("aaaa") == 0
    assert shannon_entropy("abcd") == 2
