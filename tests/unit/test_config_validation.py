import logging

import pytest

from socbox.config import _validate_scoring_config, load_config


def test_the_default_thresholds_are_valid() -> None:
    _validate_scoring_config(load_config())


@pytest.mark.parametrize("thresholds, words", [
    ({"safe": 70, "malicious": 60}, "must be less than"),
    ({"safe": "low", "malicious": 60}, "must be a number"),
    ({"safe": -1, "malicious": 60}, "must be >= 0"),
])
def test_bad_thresholds_stop_the_start(thresholds: dict, words: str) -> None:
    with pytest.raises(ValueError, match=words):
        _validate_scoring_config({"scoring": {"thresholds": thresholds}})


OLD = """
scoring:
  weights: {url_lexical: 20, whois_dns: 15}
  thresholds: {safe: 25, malicious: 60}
  blend: {analyzer_weight: 0.45, feed_weight: 0.55}
requests:
  timeout: 7
"""


def test_settings_of_the_old_score_are_ignored_with_one_warning(tmp_path, caplog) -> None:
    file = tmp_path / "local.yaml"
    file.write_text(OLD, encoding="utf-8")
    with caplog.at_level(logging.WARNING):
        config = load_config(file)
    assert config["scoring"] == load_config()["scoring"]
    assert config["requests"]["timeout"] == 7
    [warning] = [r for r in caplog.records if r.name == "socbox.config"]
    assert "weights, blend" in warning.getMessage()


def test_own_thresholds_still_count(tmp_path) -> None:
    file = tmp_path / "local.yaml"
    file.write_text("scoring: {thresholds: {malicious: 80}}", encoding="utf-8")
    assert load_config(file)["scoring"]["thresholds"] == {"safe": 30, "malicious": 80}
