"""Checks on the standalone scripts in wazuh/."""
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_loader
from pathlib import Path

import yara

REPO = Path(__file__).resolve().parent.parent


def load(name):
    loader = SourceFileLoader(name.replace("-", "_"), str(REPO / "wazuh" / name))
    mod = module_from_spec(spec_from_loader(loader.name, loader))
    loader.exec_module(mod)
    return mod


def test_yara_update_canary_matches_the_repo_rule():
    # The updater refuses every new rule set if its canary isn't detected.
    canary = load("cgscan-yara-update").EICAR
    assert len(canary) == 68
    rules = yara.compile(str(REPO / "rules" / "demo.yar"))
    assert [m.rule for m in rules.match(data=canary)] == ["eicar_test_string"]


def test_sweep_counts_files_over_the_cap(tmp_path):
    sweep = load("cgscan-sweep")
    for name, size in (("small", 10), ("big", 300 << 20), ("huge", sweep.MAX_BYTES + 1)):
        with open(tmp_path / name, "wb") as f:
            f.truncate(size)  # sparse, takes no disk space
    files, too_large = sweep.recent_files([str(tmp_path)], 0)
    assert sorted(Path(f).name for f in files) == ["big", "small"]
    assert too_large == 1
