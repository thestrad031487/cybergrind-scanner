from pathlib import Path
from cgscan.cli import scan_path
from cgscan.checks.yara_check import YaraCheck
from cgscan.core import Verdict

EICAR = (r"X5O!P%@AP[4\PZX54(P^)7CC)7}"
         r"$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*")


def test_eicar_flagged_malware(tmp_path):
    sample = tmp_path / "eicar.com"
    sample.write_text(EICAR)
    rules = Path(__file__).parent.parent / "rules"
    results = scan_path(sample, [YaraCheck(rules)])
    assert len(results) == 1
    assert results[0].verdict == Verdict.MALWARE


def test_clean_file_is_clean(tmp_path):
    f = tmp_path / "hello.txt"
    f.write_text("nothing to see here")
    rules = Path(__file__).parent.parent / "rules"
    results = scan_path(f, [YaraCheck(rules)])
    assert results[0].verdict == Verdict.CLEAN


def test_allowlist_suppresses_weak_but_not_malware():
    from cgscan.core import ScanResult, Property, Verdict
    from pathlib import Path as _P

    # allowlisted + suspicious  -> CLEAN (downgraded)
    r = ScanResult(path=_P("x"))
    r.add(Property("allowlist:nsrl", Verdict.CLEAN, "known-good"))
    r.add(Property("fuzzy:tlsh_match", Verdict.SUSPICIOUS, "near a bad file"))
    assert r.verdict == Verdict.CLEAN

    # allowlisted + malware -> MALWARE (never hidden)
    r2 = ScanResult(path=_P("y"))
    r2.add(Property("allowlist:nsrl", Verdict.CLEAN, "known-good"))
    r2.add(Property("mb:known_sample", Verdict.MALWARE, "known bad"))
    assert r2.verdict == Verdict.MALWARE


def test_eicar_quoted_inside_a_larger_file_is_not_malware(tmp_path):
    # Seen on a real Win11 disk: PSReadLine history and the Windows Search
    # index both contained the EICAR string after it was typed into a shell.
    f = tmp_path / "ConsoleHost_history.txt"
    f.write_text("$e = '" + EICAR + "'\nSet-Content x.exe $e\n")
    rules = Path(__file__).parent.parent / "rules"
    assert scan_path(f, [YaraCheck(rules)])[0].verdict == Verdict.CLEAN


def test_eicar_with_trailing_newline_still_matches(tmp_path):
    f = tmp_path / "eicar.com"
    f.write_text(EICAR + "\r\n")
    rules = Path(__file__).parent.parent / "rules"
    assert scan_path(f, [YaraCheck(rules)])[0].verdict == Verdict.MALWARE
