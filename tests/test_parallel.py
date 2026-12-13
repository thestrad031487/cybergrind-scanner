"""--jobs: forked workers give the same results, in the same order."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from cgscan import cli
from cgscan.core import Property, Verdict


class _Mark:
    name = "mark"

    def run(self, path: Path):
        data = path.read_bytes()
        out = []
        if b"bad" in data:
            out.append(Property("mark:bad", Verdict.MALWARE, f"pid-independent {path.name}"))
        if b"boom" in data:
            raise RuntimeError("check failed")
        return out


class _Pid:
    name = "pid"

    def run(self, path: Path):
        return [Property("pid", Verdict.CLEAN, str(os.getpid()))]


class _Prep:
    name = "prep"

    def __init__(self):
        self.prepared_in = None

    def prepare(self):
        self.prepared_in = os.getpid()

    def run(self, path: Path):
        # inherited from the parent through the fork
        return [Property("prep", Verdict.CLEAN, str(self.prepared_in))]


class _Net:
    name = "net"
    network = True

    def run(self, path: Path):
        assert cli._NET_SLOTS is not None
        return []


def _files(tmp_path, n=60):
    out = []
    for i in range(n):
        p = tmp_path / f"f{i:03}.bin"
        p.write_bytes(b"bad" if i % 7 == 0 else b"boom" if i % 11 == 0 else b"ok")
        out.append(p)
    return out


def _flat(results):
    return [(str(r.path), r.verdict, [(p.name, p.detail) for p in r.properties], r.errors)
            for r in results]


def test_parallel_matches_sequential(tmp_path):
    files = _files(tmp_path)
    seq = cli.scan_files(files, [_Mark()])
    par = cli.scan_files(files, [_Mark()], jobs=3)
    assert _flat(seq) == _flat(par)
    assert [r.path for r in par] == files
    assert sum(1 for r in par if r.errors) == len([i for i in range(60) if i % 11 == 0 and i % 7])


def test_work_really_runs_in_other_processes(tmp_path):
    files = _files(tmp_path)
    pids = {r.properties[0].detail for r in cli.scan_files(files, [_Pid()], jobs=2)}
    assert str(os.getpid()) not in pids and len(pids) >= 1


def test_prepare_runs_once_in_parent_before_fork(tmp_path):
    prep = _Prep()
    res = cli.scan_files(_files(tmp_path), [prep], jobs=2)
    assert {r.properties[0].detail for r in res} == {str(os.getpid())}


def test_network_checks_get_a_shared_limit(tmp_path):
    res = cli.scan_files(_files(tmp_path), [_Net()], jobs=2)
    assert not any(r.errors for r in res)
    assert cli._NET_SLOTS is None and cli._WORKER is None


def test_small_lists_stay_in_process(tmp_path):
    files = _files(tmp_path, n=3)
    pids = {r.properties[0].detail for r in cli.scan_files(files, [_Pid()], jobs=4)}
    assert pids == {str(os.getpid())}


def test_jobs_flag_validation(capsys):
    with pytest.raises(SystemExit):
        cli.main(["--jobs", "-1", "/nonexistent"])
    assert "--jobs" in capsys.readouterr().err
