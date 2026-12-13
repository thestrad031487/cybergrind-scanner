"""One readable report per cleanup, built from a case folder.

`cgscan.cli report CASE_DIR [-o report.html]` reads what the other commands
saved there, all of it plaintext (no archive password needed):

  scan-*.json                      scan reports (--case)
  remediate-*.json                 remediation records (remediate --case)
  quarantine/*.zip.log.jsonl       what quarantine remove/restore did
  remediation/*.zip.log.jsonl      hives installed, files deleted, undo

and writes one self-contained HTML file: a plain-language summary for the
owner of the machine first, the technical record after. Print it to PDF
from any browser.

Everything in those files came from a machine that may be infected (file
names, registry values, task names), so every value is HTML-escaped, and the
page's Content-Security-Policy allows no scripts, no network and no images:
a hostile file name can't turn the report into a web page that does things.
"""
from __future__ import annotations
import json
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from html import escape
from pathlib import Path


# --- gathering -----------------------------------------------------------------

def _load_json(p: Path) -> dict | None:
    try:
        return json.loads(p.read_text())
    except (OSError, ValueError):
        return None


def _load_log(p: Path) -> list[dict]:
    out = []
    try:
        for line in p.read_text().splitlines():
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    except OSError:
        pass
    return out


@dataclass
class Case:
    path: Path
    scans: list[dict] = field(default_factory=list)
    remediations: list[dict] = field(default_factory=list)
    qlogs: dict[str, list[dict]] = field(default_factory=dict)   # archive name -> log
    rlogs: dict[str, list[dict]] = field(default_factory=dict)
    problems: list[str] = field(default_factory=list)


def load_case(case: Path) -> Case:
    c = Case(Path(case))
    for p in sorted(c.path.glob("scan-*.json")):
        d = _load_json(p)
        (c.scans.append(d) if isinstance(d, dict) else c.problems.append(f"unreadable {p.name}"))
    for p in sorted(c.path.glob("remediate-*.json")):
        d = _load_json(p)
        (c.remediations.append(d) if isinstance(d, dict) else c.problems.append(f"unreadable {p.name}"))
    for sub, dest in (("quarantine", c.qlogs), ("remediation", c.rlogs)):
        for p in sorted((c.path / sub).glob("*.zip.log.jsonl")):
            dest[p.name[: -len(".log.jsonl")]] = _load_log(p)
    return c


# --- working out what happened ---------------------------------------------------

def _win(item: dict) -> str:
    return item.get("win_path") or item.get("path") or "?"


def summarise(c: Case) -> dict:
    """Everything the report shows, as plain data (also handy for tests)."""
    system, volume, autoruns, mode, scan_info = {}, None, None, None, []
    findings: dict[str, dict] = {}      # win path -> finding
    for s in c.scans:
        ar = s.get("autoruns") or {}
        system.update({k: v for k, v in (ar.get("system") or {}).items() if v})
        volume = s.get("volume") or volume
        if ar:
            autoruns = ar
        mode = s.get("mode") or mode
        scan_info.append({"started": s.get("started"), "finished": s.get("finished"),
                          "mode": s.get("mode"), "target": s.get("target"),
                          "summary": s.get("summary") or {}, "verdict": s.get("verdict")})
        for r in s.get("results") or []:
            if r.get("verdict") in (None, "Clean"):
                continue
            w = _win(r)
            f = findings.setdefault(w, {"win_path": w, "verdict": r["verdict"], "rules": [],
                                        "status": "left on disk", "sha256": None, "quarantine": None})
            for p in r.get("properties") or []:
                if p.get("weight") not in ("Clean",) and p.get("name") not in f["rules"]:
                    f["rules"].append(p["name"])
        q = s.get("quarantine") or {}
        arch = Path(q["archive"]).name if q.get("archive") else None
        for item in q.get("quarantined") or []:
            f = findings.get(_win(item))
            if f is not None:
                f.update(status="quarantined (original still on disk)", sha256=item.get("sha256"),
                         quarantine={"archive": arch, "id": item.get("id")})
        for item in q.get("not_actioned") or []:
            for f in findings.values():
                if f["win_path"].endswith(Path(item.get("path", "")).name) and f["status"] == "left on disk":
                    f["status"] = f"not touched: protected location ({item.get('reason')})"
    # Quarantine logs: what was later removed or restored.
    for arch, log in c.qlogs.items():
        state: dict[str, str] = {}
        for rec in log:
            if rec.get("action") in ("removed", "restored") and "id" in rec:
                state[rec["id"]] = rec["action"]
        for f in findings.values():
            q = f.get("quarantine")
            if q and q["archive"] == arch and q["id"] in state:
                f["status"] = {"removed": "removed (encrypted backup kept)",
                               "restored": "restored to its original place"}[state[q["id"]]]

    actions, undone, rem_archives, rem_incomplete = [], False, [], []
    for r in c.remediations:
        arch = Path(r["archive"]).name if r.get("archive") else None
        if arch:
            rem_archives.append(arch)
        if not r.get("completed"):
            rem_incomplete.append(r.get("started"))
        system.update({k: v for k, v in (r.get("system") or {}).items() if v and k not in system})
        for a in r.get("actions") or []:
            actions.append({**a, "archive": arch})
        if arch and any(rec.get("action") == "undone" for rec in c.rlogs.get(arch, [])):
            undone = True

    noteworthy = [e for e in (autoruns or {}).get("entries", []) if e.get("noteworthy")]
    removed_excl = {(a.get("value") or "").lower() for a in actions
                    if "Exclusions" in (a.get("key") or "") and a.get("status") == "verified"}
    exclusions = [{**x, "removed": x.get("value", "").lower() in removed_excl}
                  for x in (autoruns or {}).get("defender_exclusions", [])]
    done_actions = [a for a in actions if a.get("status") == "verified"]
    return {
        "system": system, "volume": volume, "scans": scan_info, "mode": mode,
        "findings": sorted(findings.values(), key=lambda f: (f["verdict"] != "Malware", f["win_path"])),
        "autoruns": autoruns, "noteworthy": noteworthy, "exclusions": exclusions,
        "actions": actions, "done_actions": done_actions, "undone": undone,
        "remediation_archives": rem_archives, "remediation_incomplete": rem_incomplete,
        "quarantine_archives": sorted(c.qlogs), "problems": c.problems,
    }


def plain_summary(s: dict) -> tuple[list[str], list[str]]:
    """(what happened, what to do next), in plain language."""
    happened, todo = [], []
    malware = [f for f in s["findings"] if f["verdict"] == "Malware"]
    others = [f for f in s["findings"] if f["verdict"] != "Malware"]
    removed = [f for f in s["findings"] if f["status"].startswith("removed")]
    still = [f for f in s["findings"] if not f["status"].startswith(("removed", "restored"))]
    if not s["findings"]:
        happened.append("No malicious or suspicious files were found.")
    else:
        parts = []
        if malware:
            parts.append(f"{len(malware)} malicious file{'s' * (len(malware) != 1)}")
        if others:
            parts.append(f"{len(others)} other flagged file{'s' * (len(others) != 1)}")
        happened.append("Found " + " and ".join(parts) + ".")
    if removed:
        happened.append(f"{len(removed)} of them {'were' if len(removed) != 1 else 'was'} removed. "
                        "An encrypted copy of each was kept in case one was a mistake.")
    linked = [e for e in s["noteworthy"] if e.get("verdict") not in (None, "Clean")]
    if linked:
        happened.append(f"{len(linked)} of them {'were' if len(linked) != 1 else 'was'} set to start "
                        "automatically with Windows.")
    persist = [a for a in s["done_actions"] if "Exclusions" not in (a.get("key") or "")]
    excl = [a for a in s["done_actions"] if "Exclusions" in (a.get("key") or "")]
    if persist:
        happened.append(f"Removed {len(persist)} automatic-start entr{'ies' if len(persist) != 1 else 'y'} "
                        "(registry and scheduled tasks). The original settings were backed up.")
    if excl:
        happened.append(f"Removed {len(excl)} Microsoft Defender exclusion{'s' * (len(excl) != 1)} "
                        "that stopped Defender from checking those files.")
    if s["undone"]:
        happened.append("The registry changes were later undone and the original settings restored.")

    if still:
        todo.append(f"{len(still)} flagged file{'s are' if len(still) != 1 else ' is'} still on the disk "
                    "(see Findings). Review before deciding what to do with "
                    f"{'them' if len(still) != 1 else 'it'}.")
    left_excl = [x for x in s["exclusions"] if not x["removed"]]
    if left_excl:
        todo.append(f"{len(left_excl)} Defender exclusion{'s were' if len(left_excl) != 1 else ' was'} "
                    "left in place: " + ", ".join(x["value"] for x in left_excl)
                    + ". Remove any you don't recognise (Windows Security > Virus & threat protection > "
                      "Manage settings > Exclusions).")
    other_notes = [e for e in s["noteworthy"] if e.get("verdict") in (None, "Clean")]
    if other_notes:
        todo.append(f"{len(other_notes)} other startup entr{'ies look' if len(other_notes) != 1 else 'y looks'} "
                    "unusual but weren't linked to a known-bad file. Worth a look.")
    if s["remediation_incomplete"]:
        todo.append("A remediation run stopped part-way. Run its undo command (see Changes) before "
                    "booting Windows.")
    if s["volume"] and s["volume"].get("dirty"):
        todo.append("The disk was not shut down cleanly. Boot Windows and let it check the disk.")
    if malware:
        todo.append("Start Windows, install all updates and run a full Microsoft Defender scan.")
        todo.append("Change passwords for important accounts (email, banking) from a clean device, "
                    "and turn on two-step sign-in where you can.")
    todo.append("Keep the encrypted backups for a few weeks, then delete them.")
    return happened, todo


# --- HTML ----------------------------------------------------------------------

CSS = """
:root{--ink:#1d2330;--mute:#5b6478;--line:#d9dde6;--bad:#b3261e;--warn:#8a5a00;--ok:#1f6f43;--bg:#f6f7f9}
*{box-sizing:border-box}body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);
margin:0;background:#fff}main{max-width:960px;margin:0 auto;padding:32px 24px 64px}
h1{font-size:26px;margin:0 0 4px}h2{font-size:19px;margin:36px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
h3{font-size:15px;margin:22px 0 6px}.sub{color:var(--mute);margin:0 0 20px}
.card{background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:14px 20px;margin:12px 0}
.card h3{margin-top:0}.rules{word-break:normal;white-space:nowrap}
.card ul{margin:6px 0 0;padding-left:20px}.card li{margin:4px 0}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin:14px 0}
.stat{border:1px solid var(--line);border-radius:8px;padding:10px 14px}.stat b{display:block;font-size:22px}
.stat span{color:var(--mute);font-size:13px}
table{width:100%;border-collapse:collapse;font-size:13px;margin:8px 0}th,td{text-align:left;vertical-align:top;
padding:6px 8px;border-bottom:1px solid var(--line)}th{color:var(--mute);font-weight:600}
code,.mono{font:12px/1.4 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;word-break:break-all}
.tag{display:inline-block;padding:1px 7px;border-radius:10px;font-size:12px;font-weight:600;border:1px solid}
.Malware{color:var(--bad);border-color:var(--bad)}.Suspicious,.Pup{color:var(--warn);border-color:var(--warn)}
.ok{color:var(--ok)}.bad{color:var(--bad)}.mute{color:var(--mute)}dl{display:grid;grid-template-columns:max-content 1fr;
gap:4px 16px;margin:8px 0}dt{color:var(--mute)}dd{margin:0}
footer{margin-top:40px;color:var(--mute);font-size:12px}
@media print{main{padding:0}h2{break-after:avoid}tr,.card{break-inside:avoid}body{font-size:12px}}
"""


def _e(v) -> str:
    return escape("" if v is None else str(v), quote=True)


def _p(v) -> str:
    """A path: escaped, with soft break points after each backslash."""
    return _e(v).replace("\\", "\\<wbr>")


def _sig(sig: dict | None) -> str:
    """Signature of an autorun target, as a short coloured line."""
    if not sig:
        return ""
    from cgscan.autoruns import signature_label
    cls = {"microsoft": "ok", "other": "mute", "unverified": "mute"}.get(sig.get("status"), "bad")
    title = f' title="{_e(sig.get("how"))}"' if sig.get("how") else ""
    return f'<br><span class="{cls}"{title}>{_e(signature_label(sig))}</span>'


def _tag(verdict: str | None) -> str:
    v = verdict or "Unknown"
    return f'<span class="tag {_e(v)}">{_e(v)}</span>'


def render(s: dict, *, generated: str | None = None, case_name: str = "") -> str:
    happened, todo = plain_summary(s)
    sysi = s["system"]
    title = sysi.get("computer_name") or case_name or "Windows computer"
    gen = generated or datetime.now(timezone.utc).isoformat(timespec="seconds")
    H: list[str] = []
    add = H.append
    add("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">")
    add("<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'\">")
    add("<meta name=\"referrer\" content=\"no-referrer\">")
    add(f"<title>Cleanup report: {_e(title)}</title><style>{CSS}</style></head><body><main>")
    add(f"<h1>Cleanup report: {_e(title)}</h1>")
    win = " ".join(x for x in (sysi.get("windows"), sysi.get("version")) if x)
    sub = [x for x in (_e(win), "build " + _e(sysi["build"]) if sysi.get("build") else "") if x]
    sub.append("report generated " + _e(gen))
    add(f"<p class=\"sub\">{' · '.join(sub)}</p>")

    malware = sum(1 for f in s["findings"] if f["verdict"] == "Malware")
    removed = sum(1 for f in s["findings"] if f["status"].startswith("removed"))
    add("<div class=\"grid\">")
    for n, label in ((malware, "malicious files"), (removed, "files removed"),
                     (len([e for e in s["noteworthy"] if e.get("verdict") not in (None, 'Clean')]),
                      "auto-start entries pointing at them"),
                     (len(s["done_actions"]), "settings changed")):
        add(f"<div class=\"stat\"><b>{n}</b><span>{_e(label)}</span></div>")
    add("</div>")
    add("<div class=\"card\"><h3>What happened</h3><ul>" + "".join(f"<li>{_e(x)}</li>" for x in happened)
        + "</ul></div>")
    add("<div class=\"card\"><h3>What to do next</h3><ul>" + "".join(f"<li>{_e(x)}</li>" for x in todo)
        + "</ul></div>")

    # Findings
    add("<h2>Findings</h2>")
    if not s["findings"]:
        add("<p class=\"mute\">Nothing flagged.</p>")
    else:
        add("<table><tr><th>File</th><th>Verdict</th><th>Why</th><th>Status</th></tr>")
        for f in s["findings"]:
            q = f.get("quarantine")
            qtxt = f"<br><span class=\"mute\">quarantine {_e(q['archive'])} item {_e(q['id'])}</span>" if q else ""
            sha = f"<br><span class=\"mute mono\">sha256 {_e(f['sha256'])}</span>" if f.get("sha256") else ""
            add(f"<tr><td class=\"mono\">{_p(f['win_path'])}{sha}</td><td>{_tag(f['verdict'])}</td>"
                f"<td class=\"mono rules\">{'<br>'.join(_e(r) for r in f['rules'])}</td>"
                f"<td>{_e(f['status'])}{qtxt}</td></tr>")
        add("</table>")

    # Startup entries
    add("<h2>Programs set to start automatically</h2>")
    ar = s["autoruns"]
    if not ar:
        add("<p class=\"mute\">No startup analysis in this case (run the scan with --autoruns).</p>")
    else:
        sm = ar.get("summary") or {}
        add(f"<p>{_e(sm.get('entries', 0))} startup entries read from the registry, scheduled tasks "
            f"and Startup folders; {_e(len(s['noteworthy']))} worth a look.</p>")
        if s["noteworthy"]:
            add("<table><tr><th>Where</th><th>Starts</th><th>Verdict</th><th>Why it's listed</th></tr>")
            for e in s["noteworthy"]:
                targets = "<br>".join(_p(t.get("win_path")) + ("" if t.get("exists") else " <span class=\"mute\">(missing)</span>")
                                      + _sig(t.get("signature"))
                                      for t in e.get("targets") or [])
                add(f"<tr><td class=\"mono\">{_p(e.get('location'))}<br><b>{_e(e.get('name'))}</b></td>"
                    f"<td class=\"mono\">{targets or _p(e.get('command'))}</td>"
                    f"<td>{_tag(e.get('verdict')) if e.get('verdict') else '<span class=mute>-</span>'}</td>"
                    f"<td>{_e(', '.join(e.get('flags') or []))}</td></tr>")
            add("</table>")
        if s["exclusions"]:
            add("<h3>Microsoft Defender exclusions</h3><table><tr><th>Type</th><th>Excluded</th><th>Now</th></tr>")
            for x in s["exclusions"]:
                now = "<span class=\"ok\">removed</span>" if x["removed"] else "<span class=\"bad\">still set</span>"
                add(f"<tr><td>{_e(x.get('type'))}</td><td class=\"mono\">{_p(x.get('value'))}</td><td>{now}</td></tr>")
            add("</table>")

    # Changes
    add("<h2>Changes made</h2>")
    if not s["actions"]:
        add("<p class=\"mute\">No registry or task changes were made.</p>")
    else:
        add("<table><tr><th>#</th><th>Change</th><th>Status</th></tr>")
        for a in s["actions"]:
            what = {"delete_value": "Deleted value", "set_value": f"Set value to {a.get('data')!r}",
                    "delete_task": "Deleted scheduled task", "delete_file": "Deleted file",
                    "manual": "Needs a person"}.get(a.get("kind"), a.get("kind"))
            where = a.get("task") or (f"{a.get('hive')}\\{a.get('key')} :: {a.get('value')}"
                                      if a.get("key") else a.get("file") or "")
            st = a.get("status")
            cls = "ok" if st == "verified" else ("bad" if st == "failed" else "mute")
            add(f"<tr><td>{_e(a.get('id'))}</td><td>{_e(what)}<br><span class=\"mono\">{_p(where)}</span>"
                f"<br><span class=\"mute\">{_e(a.get('reason'))}</span></td><td class=\"{cls}\">{_e(st)}</td></tr>")
        add("</table>")
        for arch in s["remediation_archives"]:
            add(f"<p class=\"mute\">Undo: <code>python -m cgscan.cli remediate undo "
                f"{_e(Path('remediation') / arch)}</code></p>")

    # Technical
    add("<h2>Technical details</h2><dl>")
    for k in ("computer_name", "windows", "version", "build", "edition", "registered_owner", "installed"):
        if sysi.get(k):
            add(f"<dt>{_e(k.replace('_', ' '))}</dt><dd>{_e(sysi[k])}</dd>")
    v = s["volume"] or {}
    if v:
        dirty = {True: "dirty (not shut down cleanly)", False: "clean", None: "unknown"}[v.get("dirty")]
        add(f"<dt>disk</dt><dd>{_e(v.get('fstype'))} on {_e(v.get('source'))}, {_e(dirty)}</dd>")
    if ar and ar.get("hives"):
        add(f"<dt>registry hives</dt><dd>{_e(', '.join(f'{k} {v}' for k, v in ar['hives'].items()))}</dd>")
    add("</dl>")
    for sc in s["scans"]:
        sm = sc["summary"]
        add(f"<p class=\"mute\">Scan {_e(sc.get('started'))} → {_e(sc.get('finished'))} ({_e(sc.get('mode'))}): "
            f"{_e(sm.get('files'))} files, {_e(sm.get('malware', 0))} malware, {_e(sm.get('suspicious', 0))} "
            f"suspicious, {_e(sm.get('skipped', 0))} skipped.</p>")
    for arch in s["quarantine_archives"]:
        add(f"<p class=\"mute\">Quarantine archive: <code>{_e(Path('quarantine') / arch)}</code> "
            "(restore with <code>quarantine restore</code>).</p>")
    for p in s["problems"]:
        add(f"<p class=\"bad\">{_e(p)}</p>")
    add("<footer>Made by cybergrind-scanner. File and registry names come from the scanned computer "
        "and are shown as plain text.</footer></main></body></html>")
    return "".join(H)


def cli_main(argv: list[str]) -> int:
    import argparse
    import sys
    ap = argparse.ArgumentParser(prog="cgscan report", description="build an HTML report from a case folder")
    ap.add_argument("case", type=Path)
    ap.add_argument("-o", "--output", type=Path, help="default: CASE/report.html")
    ap.add_argument("--json", action="store_true", help="print the summary data instead")
    args = ap.parse_args(argv)
    if not args.case.is_dir():
        print(f"error: not a folder: {args.case}", file=sys.stderr)
        return 2
    c = load_case(args.case)
    if not c.scans and not c.remediations:
        print(f"error: no scan-*.json or remediate-*.json in {args.case}", file=sys.stderr)
        return 2
    s = summarise(c)
    if args.json:
        print(json.dumps({**s, "plain": plain_summary(s)}, indent=2, default=str))
        return 0
    out = args.output or args.case / "report.html"
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(render(s, case_name=args.case.name))
    print(f"Report: {out}")
    return 0
