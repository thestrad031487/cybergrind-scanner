import json
import pytest
from cgscan.cli import main, read_file_list, EXIT_ERROR


def test_read_file_list_skips_blank_lines(tmp_path):
    lst = tmp_path / "list.txt"
    lst.write_text("/a/one\n\n/b/two with space\r\n   \n")
    assert [str(p) for p in read_file_list(str(lst))] == ["/a/one", "/b/two with space"]


def test_read_file_list_from_stdin(monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO("/x\n/y\n"))
    assert [str(p) for p in read_file_list("-")] == ["/x", "/y"]


def test_target_and_files_from_together_is_usage_error(tmp_path):
    with pytest.raises(SystemExit) as e:
        main([str(tmp_path), "--files-from", "-"])
    assert e.value.code == 2


def test_neither_target_nor_files_from_is_usage_error():
    with pytest.raises(SystemExit) as e:
        main([])
    assert e.value.code == 2


def test_missing_list_file_returns_error_json(tmp_path, capsys):
    code = main(["--files-from", str(tmp_path / "nope.txt"), "--json"])
    assert code == EXIT_ERROR
    out = json.loads(capsys.readouterr().out)
    assert "cannot read file list" in out["error"]


def test_vanished_files_are_skipped_not_errors(tmp_path, capsys):
    lst = tmp_path / "list.txt"
    lst.write_text(f"{tmp_path / 'gone-1'}\n{tmp_path / 'gone-2'}\n")
    code = main(["--files-from", str(lst), "--json"])
    assert code == 0
    out = json.loads(capsys.readouterr().out)
    assert out["summary"]["files"] == 0
    assert out["summary"]["skipped"] == 2
