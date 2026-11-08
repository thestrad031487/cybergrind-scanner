import json
from pathlib import Path
from cgscan.cli import main, exit_code_for, EXIT_ERROR
from cgscan.core import ScanResult, Property, Verdict


def _r(*weights, names=None, errors=()):
    r = ScanResult(path=Path("/x"))
    for i, w in enumerate(weights):
        name = names[i] if names else f"test:{i}"
        r.add(Property(name, w))
    r.errors.extend(errors)
    return r


def test_empty_and_clean_are_zero():
    assert exit_code_for([]) == 0
    assert exit_code_for([_r(), _r()]) == 0


def test_each_verdict_maps():
    assert exit_code_for([_r(Verdict.PUP)]) == 10
    assert exit_code_for([_r(Verdict.SUSPICIOUS)]) == 20
    assert exit_code_for([_r(Verdict.MALWARE)]) == 30


def test_worst_file_wins():
    assert exit_code_for([_r(Verdict.PUP), _r(Verdict.MALWARE), _r()]) == 30


def test_allowlist_suppression_flows_to_exit_code():
    r = _r(Verdict.SUSPICIOUS, Verdict.CLEAN, names=["yara:x", "allowlist:nsrl"])
    assert exit_code_for([r]) == 0


def test_errors_with_no_detection_are_not_clean():
    assert exit_code_for([_r(errors=["hash: timeout"])]) == EXIT_ERROR


def test_detection_beats_error():
    assert exit_code_for([_r(Verdict.SUSPICIOUS, errors=["hash: timeout"])]) == 20


def test_missing_target_returns_error_json(tmp_path, capsys):
    code = main([str(tmp_path / "nope"), "--json"])
    assert code == EXIT_ERROR
    out = json.loads(capsys.readouterr().out)
    assert out["exit_code"] == EXIT_ERROR
    assert "does not exist" in out["error"]
