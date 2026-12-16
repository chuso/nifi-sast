import nifi_sast


def test_exposes_version() -> None:
    assert nifi_sast.__version__ == "0.1.0"
