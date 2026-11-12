import pytest
import yara
from pathlib import Path
from cgscan.core import Verdict
from cgscan.checks.yara_check import YaraCheck, weight_for, compile_dirs, rule_sources

MARK = "cgscan-yara-unit-test-marker"


def _rule(name, meta):
    lines = "\n        ".join(f"{k} = {v}" for k, v in meta.items())
    return f"""
rule {name} {{
    meta:
        {lines}
    strings:
        $m = "{MARK}"
    condition:
        $m
}}
"""


@pytest.mark.parametrize("meta, expected", [
    ({"weight": '"malware"'}, Verdict.MALWARE),
    ({"weight": '"PUP"'}, Verdict.PUP),
    ({"weight": '"nonsense"'}, Verdict.SUSPICIOUS),
    ({"weight": '"pup"', "score": 95}, Verdict.PUP),   # weight wins over score
    ({"score": 100}, Verdict.MALWARE),
    ({"score": 80}, Verdict.MALWARE),
    ({"score": 79}, Verdict.SUSPICIOUS),
    ({"score": 60}, Verdict.SUSPICIOUS),
    ({"score": 59}, Verdict.PUP),
    ({"score": 40}, Verdict.PUP),
    ({"score": 39}, None),
    ({"score": '"abc"'}, Verdict.SUSPICIOUS),
    ({}, Verdict.SUSPICIOUS),
])
def test_weight_for(meta, expected):
    plain = {k: (v.strip('"') if isinstance(v, str) else v) for k, v in meta.items()}
    assert weight_for(plain) == expected


def _setup(tmp_path, meta):
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "t.yar").write_text(_rule("t_rule", {"description": '"unit test"', **meta}))
    target = tmp_path / "sample.bin"
    target.write_text(f"xx {MARK} xx")
    return rules, target


def test_source_rules_with_score_map_to_malware(tmp_path):
    rules, target = _setup(tmp_path, {"score": 90})
    props = YaraCheck(rules).run(target)
    assert [(p.name, p.weight, p.detail) for p in props] == \
        [("yara:t_rule", Verdict.MALWARE, "unit test")]


def test_low_score_rule_is_ignored(tmp_path):
    rules, target = _setup(tmp_path, {"score": 30})
    assert YaraCheck(rules).run(target) == []


def test_compiled_rules_load_from_argument_and_env(tmp_path, monkeypatch):
    rules, target = _setup(tmp_path, {"score": 70})
    yarc = tmp_path / "rules.yarc"
    compile_dirs([rules]).save(str(yarc))

    by_arg = YaraCheck(Path("/nonexistent"), compiled=yarc).run(target)
    assert [p.weight for p in by_arg] == [Verdict.SUSPICIOUS]

    monkeypatch.setenv("CGSCAN_YARA_COMPILED", str(yarc))
    by_env = YaraCheck(Path("/nonexistent")).run(target)
    assert [p.weight for p in by_env] == [Verdict.SUSPICIOUS]


def test_missing_compiled_file_fails_loudly(tmp_path):
    with pytest.raises(yara.Error):
        YaraCheck(Path("/nonexistent"), compiled=tmp_path / "missing.yarc")


def test_compiled_file_in_rules_dir_is_not_treated_as_source(tmp_path):
    rules, target = _setup(tmp_path, {"score": 90})
    compile_dirs([rules]).save(str(rules / "rules.yarc"))
    assert list(rule_sources([rules]).values()) == [str(rules / "t.yar")]
    assert len(YaraCheck(rules).run(target)) == 1
