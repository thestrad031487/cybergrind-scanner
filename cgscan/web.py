"""Local web UI (roadmap step 6).

`cgscan.cli serve --case-root ~/cases` serves the case folders under one
root: a list of cases, each case's report, its plain-text records and logs,
and buttons that start scans and reports. Every action runs the real CLI as
a background job (see jobs.py). Remediation and deletion are not in the UI
yet.

Locked down on purpose, because a browser is a hostile neighbour:

* Listens on 127.0.0.1 only. There is no option to bind anywhere else; for
  remote use, tunnel with `ssh -L PORT:127.0.0.1:PORT host`.
* A random token per run, printed once. The first request must carry it in
  the URL; it is then moved into an HttpOnly, SameSite=Strict cookie and the
  URL is redirected without it, so it doesn't sit in browser history.
* The Host header must be 127.0.0.1:PORT or localhost:PORT, which stops DNS
  rebinding (a web page pointing its own hostname at 127.0.0.1).
* Every form carries a per-run CSRF token, and a POST must also send a
  matching Origin header. Bodies are small, url-encoded forms only.
* No JavaScript at all: a running job's page refreshes itself with a meta
  refresh. Every response forbids framing, MIME sniffing, referrers and
  caching, and carries a CSP with no scripts, no images and no network.
* Volumes are picked from the mounted NTFS volumes that hold a Windows
  install, never typed in. Case names are a short safe character set. Case
  and file paths are checked against what is actually on disk (no "..", no
  symlinks), and every value is HTML-escaped.
"""
from __future__ import annotations
import hmac
import json
import os
import re
import secrets
import sys
from datetime import datetime, timezone
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

from cgscan import jobs as jb
from cgscan import report as rp

BIND = "127.0.0.1"
DEFAULT_PORT = 8742
COOKIE = "cgscan_session"
CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
VIEWABLE = (".json", ".jsonl")
MAX_VIEW = 5 * 1024 * 1024
MAX_FORM = 64 * 1024
CASE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
LOCK_DIR = ".cgscan-locks"
MIN_PASS = 12


def _e(v) -> str:
    return escape("" if v is None else str(v), quote=True)


def _q(name: str) -> str:
    return quote(name, safe="")


# --- what's in the case root ---------------------------------------------------

def is_case_dir(p: Path) -> bool:
    return (p.is_dir() and not p.is_symlink() and not p.name.startswith(".")
            and (any(p.glob("scan-*.json")) or any(p.glob("remediate-*.json"))
                 or any(p.glob("jobs/*.json"))))


def list_cases(root: Path) -> list[dict]:
    out = []
    try:
        children = sorted(root.iterdir())
    except OSError:
        return out
    for p in children:
        if not is_case_dir(p):
            continue
        try:
            s = rp.summarise(rp.load_case(p))
        except Exception as e:  # a broken case shouldn't hide the others
            out.append({"name": p.name, "error": f"{type(e).__name__}: {e}"})
            continue
        latest = max((f.stat().st_mtime for f in p.rglob("*") if f.is_file() and not f.is_symlink()),
                     default=p.stat().st_mtime)
        running = [j for j in jb.list_jobs(p) if j.get("state") == "running"]
        out.append({
            "name": p.name,
            "computer": s["system"].get("computer_name"),
            "windows": " ".join(x for x in (s["system"].get("windows"), s["system"].get("version")) if x),
            "malware": sum(1 for f in s["findings"] if f["verdict"] == "Malware"),
            "removed": sum(1 for f in s["findings"] if f["status"].startswith("removed")),
            "changes": len(s["done_actions"]),
            "running": len(running),
            "updated": datetime.fromtimestamp(latest, timezone.utc).isoformat(timespec="seconds"),
        })
    return out


def resolve_case(root: Path, name: str) -> Path | None:
    """The case folder called name, only if it's a real direct child."""
    if not name or not CASE_NAME.match(name):
        return None
    p = root / name
    if p.is_symlink() or not is_case_dir(p):
        return None
    if Path(os.path.realpath(p)).parent != Path(os.path.realpath(root)):
        return None
    return p


def case_files(case: Path) -> list[dict]:
    out = []
    for p in sorted(case.rglob("*")):
        if p.is_symlink() or not p.is_file() or p.name.startswith("."):
            continue
        rel = p.relative_to(case).as_posix()
        out.append({"rel": rel, "size": p.stat().st_size,
                    "viewable": p.suffix in VIEWABLE and p.stat().st_size <= MAX_VIEW})
    return out


def resolve_file(case: Path, rel: str) -> Path | None:
    """A viewable file inside the case, by relative path. No links, no '..'."""
    parts = rel.split("/")
    if not rel or any(x in ("", ".", "..") or x.startswith(".") for x in parts):
        return None
    p = case
    for part in parts:
        p = p / part
        if p.is_symlink():
            return None
    if not p.is_file() or p.suffix not in VIEWABLE or p.stat().st_size > MAX_VIEW:
        return None
    real_case = Path(os.path.realpath(case))
    if real_case not in Path(os.path.realpath(p)).parents:
        return None
    return p


# --- mounted Windows volumes ------------------------------------------------------

def windows_mounts(mountinfo: str | None = None) -> list[dict]:
    """Mounted NTFS volumes that hold a Windows install, with their state."""
    from cgscan.autoruns import ci_path
    from cgscan.offline import NTFS_FSTYPES, _unescape_mountinfo, volume_state
    if mountinfo is None:
        try:
            mountinfo = Path("/proc/self/mountinfo").read_text()
        except OSError:
            return []
    out, seen = [], set()
    for line in mountinfo.splitlines():
        left, sep, right = line.partition(" - ")
        f, r = left.split(), right.split()
        if not sep or len(f) < 5 or not r or r[0] not in NTFS_FSTYPES:
            continue
        mp = _unescape_mountinfo(f[4])
        if mp in seen:
            continue
        seen.add(mp)
        try:
            if ci_path(Path(mp), "Windows", "System32", "config") is None:
                continue
        except OSError:
            continue
        st = volume_state(Path(mp), mountinfo)
        out.append({"path": mp, "fstype": st["fstype"], "source": st["source"],
                    "rw": st["rw"], "dirty": st["dirty"]})
    return out


def find_mount(mounts: list[dict], path: str) -> dict | None:
    return next((m for m in mounts if m["path"] == path), None)


def last_volume(case: Path) -> str | None:
    for j in jb.list_jobs(case):
        if j.get("volume"):
            return j["volume"]
    return None


# --- pages ----------------------------------------------------------------------

STYLE = """
*{box-sizing:border-box}body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1d2330;margin:0}
header{background:#1d2330;color:#fff;padding:10px 24px}header a{color:#fff;text-decoration:none;font-weight:600}
main{max-width:1000px;margin:0 auto;padding:24px}h1{font-size:22px;margin:0 0 14px}h2{font-size:17px;margin:26px 0 8px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #d9dde6;vertical-align:top}
th{color:#5b6478;font-weight:600}a{color:#1a4fb3}.mute{color:#5b6478}.bad{color:#b3261e;font-weight:600}.ok{color:#1f6f43}
.mono,pre{font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
pre{background:#f6f7f9;border:1px solid #d9dde6;border-radius:6px;padding:12px;white-space:pre-wrap;word-break:break-all}
.note{background:#f6f7f9;border:1px solid #d9dde6;border-radius:8px;padding:10px 14px;margin:0 0 16px}
form.panel{border:1px solid #d9dde6;border-radius:8px;padding:14px 16px;margin:0 0 16px}
form.panel label{display:block;margin:6px 0}input[type=text],input[type=password],select{font:inherit;padding:5px 8px;
border:1px solid #b9c0cc;border-radius:6px;min-width:280px}button{font:inherit;padding:6px 14px;border-radius:6px;
border:1px solid #1d2330;background:#1d2330;color:#fff;cursor:pointer}button.plain{background:#fff;color:#1d2330}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
"""

# Form styles for pages built by report.render, which has its own stylesheet.
FORM_CSS = """
form label{display:block;margin:6px 0}input[type=text],input[type=password],select{font:inherit;padding:5px 8px;
border:1px solid #b9c0cc;border-radius:6px;min-width:260px}button{font:inherit;padding:6px 14px;border-radius:6px;
border:1px solid #1d2330;background:#1d2330;color:#fff;cursor:pointer}.row{display:flex;gap:12px;flex-wrap:wrap}
.card h2{font-size:15px;margin:0 0 6px;border:0;padding:0}
"""


def page(title: str, body: str, refresh: int | None = None) -> str:
    meta = f"<meta http-equiv=\"refresh\" content=\"{int(refresh)}\">" if refresh else ""
    return (f"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">{meta}"
            f"<title>{_e(title)} · cybergrind-scanner</title><style>{STYLE}</style></head><body>"
            f"<header><a href=\"/\">cybergrind-scanner</a> <span class=\"mute\">· local</span></header>"
            f"<main>{body}</main></body></html>")


def _csrf(csrf: str) -> str:
    return f"<input type=\"hidden\" name=\"csrf\" value=\"{_e(csrf)}\">"


def _volume_select(mounts: list[dict], selected: str | None) -> str:
    if not mounts:
        return ("<p class=\"bad\">No mounted Windows volume found. Mount the Windows partition "
                "(read-only to look, read-write to quarantine), then reload this page.</p>")
    opts = []
    for m in mounts:
        state = ("read-write" if m["rw"] else "read-only") + ", " + \
                {True: "DIRTY", False: "clean", None: "clean state unknown"}[m["dirty"]]
        sel = " selected" if m["path"] == selected else ""
        opts.append(f"<option value=\"{_e(m['path'])}\"{sel}>{_e(m['path'])} ({_e(m['fstype'])}, {state})</option>")
    return f"<label>Windows volume <select name=\"volume\">{''.join(opts)}</select></label>"


def scan_form(action: str, csrf: str, mounts: list[dict], selected: str | None, *, new: bool) -> str:
    name = ("<label>Case name <input type=\"text\" name=\"case\" maxlength=\"64\" autocomplete=\"off\" "
            "placeholder=\"e.g. moms-laptop-2026-12\"></label>") if new else ""
    return (f"<form class=\"panel\" method=\"post\" action=\"{_e(action)}\">{_csrf(csrf)}"
            f"<h2 style=\"margin-top:0\">{'Start a new case' if new else 'Scan again'}</h2>{name}"
            f"{_volume_select(mounts, selected)}"
            "<label><input type=\"radio\" name=\"depth\" value=\"autoruns-only\" checked> Quick: only files that "
            "start automatically (seconds)</label>"
            "<label><input type=\"radio\" name=\"depth\" value=\"full\"> Full: every file plus startup entries "
            "(20+ minutes on Windows 11)</label>"
            "<label><input type=\"checkbox\" name=\"allow_rw\" value=\"1\"> The volume is mounted read-write "
            "and I mean it (needed to quarantine)</label>"
            "<label><input type=\"checkbox\" name=\"quarantine\" value=\"1\"> Quarantine malware "
            "(copies only; nothing is deleted)</label>"
            "<div class=\"row\"><label>Archive password <input type=\"password\" name=\"password\" "
            "autocomplete=\"new-password\"></label><label>Again <input type=\"password\" name=\"password2\" "
            "autocomplete=\"new-password\"></label></div>"
            f"<p class=\"mute\">Only needed with quarantine; at least {MIN_PASS} characters. Keep it in your "
            "password manager: the archive can't be opened without it.</p>"
            f"<button type=\"submit\">{'Create case and scan' if new else 'Start scan'}</button></form>")


def cases_page(root: Path, csrf: str, mounts: list[dict]) -> str:
    cases = list_cases(root)
    rows = []
    for c in cases:
        link = f"<a href=\"/case/{_q(c['name'])}\">{_e(c['name'])}</a>"
        if "error" in c:
            rows.append(f"<tr><td>{link}</td><td colspan=\"5\" class=\"bad\">{_e(c['error'])}</td></tr>")
            continue
        mal = f"<span class=\"bad\">{c['malware']}</span>" if c["malware"] else "0"
        run = f" <span class=\"mute\">({c['running']} running)</span>" if c["running"] else ""
        rows.append(f"<tr><td>{link}{run}</td><td>{_e(c['computer'] or '-')}<br><span class=\"mute\">"
                    f"{_e(c['windows'])}</span></td><td>{mal}</td><td>{c['removed']}</td>"
                    f"<td>{c['changes']}</td><td class=\"mute\">{_e(c['updated'])}</td></tr>")
    body = f"<h1>Cases</h1><p class=\"mute\">Case root: <span class=\"mono\">{_e(root)}</span></p>"
    if rows:
        body += ("<table><tr><th>Case</th><th>Computer</th><th>Malware</th><th>Removed</th>"
                 "<th>Changes</th><th>Last activity</th></tr>" + "".join(rows) + "</table>")
    else:
        body += "<div class=\"note\">No cases yet.</div>"
    body += scan_form("/new", csrf, mounts, None, new=True)
    return page("Cases", body)


def jobs_table(case: Path) -> str:
    recs = jb.list_jobs(case)
    if not recs:
        return "<p class=\"mute\">No jobs yet.</p>"
    rows = []
    for j in recs[:20]:
        cls = {"done": "ok", "failed": "bad", "orphaned": "bad"}.get(j.get("state"), "mute")
        code = "" if j.get("exit_code") is None else f" (exit {j['exit_code']})"
        rows.append(f"<tr><td><a href=\"/case/{_q(case.name)}/job/{_q(j['id'])}\">{_e(j['id'])}</a></td>"
                    f"<td>{_e(j.get('kind'))}</td><td class=\"{cls}\">{_e(j.get('state'))}{code}</td>"
                    f"<td class=\"mute\">{_e(j.get('started') or j.get('created'))}</td></tr>")
    return ("<table><tr><th>Job</th><th>What</th><th>State</th><th>Started</th></tr>"
            + "".join(rows) + "</table>")


def report_page(case: Path, csrf: str, mounts: list[dict]) -> str:
    html = rp.render(rp.summarise(rp.load_case(case)), case_name=case.name)
    q = _q(case.name)
    nav = (f"<p class=\"sub\"><a href=\"/\">All cases</a> · <a href=\"/case/{q}/files\">Records and logs</a></p>"
           f"<div class=\"card\"><h3>Jobs</h3>{jobs_table(case)}"
           f"<form method=\"post\" action=\"/case/{q}/report\" style=\"margin-top:10px\">{_csrf(csrf)}"
           "<button type=\"submit\" style=\"font:inherit;padding:5px 12px\">Save report.html for this case"
           "</button></form></div>"
           + scan_form(f"/case/{q}/scan", csrf, mounts, last_volume(case), new=False)
               .replace("form class=\"panel\"", "form class=\"card\""))
    html = html.replace("</style>", FORM_CSS + "</style>", 1)
    # The standalone report says no-referrer; on this page that would turn the
    # forms' Origin into "null". Nothing here links or loads off-site anyway.
    html = html.replace('<meta name="referrer" content="no-referrer">',
                        '<meta name="referrer" content="same-origin">', 1)
    return html.replace("<main>", "<main>" + nav, 1)


def files_page(case: Path) -> str:
    q = _q(case.name)
    rows = []
    for f in case_files(case):
        name = (f"<a href=\"/case/{q}/file/{quote(f['rel'])}\">{_e(f['rel'])}</a>" if f["viewable"]
                else _e(f["rel"]) + (" <span class=\"mute\">(encrypted archive)</span>"
                                     if f["rel"].endswith(".zip") else ""))
        rows.append(f"<tr><td class=\"mono\">{name}</td><td>{f['size']:,}</td></tr>")
    body = (f"<p><a href=\"/case/{q}\">Back to report</a></p><h1>{_e(case.name)}: records and logs</h1>"
            "<table><tr><th>File</th><th>Bytes</th></tr>" + "".join(rows) + "</table>")
    return page(case.name, body)


def file_page(case: Path, f: Path) -> str:
    text = f.read_text(encoding="utf-8", errors="replace")
    try:
        if f.suffix == ".json":
            text = json.dumps(json.loads(text), indent=2)
        elif f.suffix == ".jsonl":
            text = "\n".join(json.dumps(json.loads(l)) for l in text.splitlines() if l.strip())
    except ValueError:
        pass
    q = _q(case.name)
    body = (f"<p><a href=\"/case/{q}/files\">Back to files</a></p>"
            f"<h1 class=\"mono\">{_e(f.relative_to(case).as_posix())}</h1><pre>{_e(text)}</pre>")
    return page(f.name, body)


def job_page(case: Path, job_id: str, csrf: str) -> str | None:
    rec = next((j for j in jb.list_jobs(case) if j.get("id") == job_id), None)
    if rec is None:
        return None
    try:
        log, _ = jb.read_log(case, job_id, limit=MAX_VIEW)
    except (OSError, jb.JobError):
        log = ""
    q = _q(case.name)
    running = rec.get("state") == "running"
    cancel = ""
    if running and not rec.get("writes"):
        cancel = (f"<form method=\"post\" action=\"/case/{q}/job/{_q(job_id)}/cancel\">{_csrf(csrf)}"
                  "<button class=\"plain\" type=\"submit\">Cancel</button></form>")
    state = rec.get("state")
    code = "" if rec.get("exit_code") is None else f", exit code {rec['exit_code']}"
    hint = {30: "Malware found.", 20: "Suspicious files found.", 10: "Potentially unwanted files found.",
            0: "Nothing flagged."}.get(rec.get("exit_code"), "")
    body = (f"<p><a href=\"/case/{q}\">Back to case</a></p><h1>{_e(rec.get('kind'))} job</h1>"
            f"<div class=\"note\">State: <b>{_e(state)}</b>{_e(code)}. {_e(hint)}"
            f"{' This page refreshes every 2 seconds.' if running else ''}"
            f"{'<br>' + _e(rec.get('error')) if rec.get('error') else ''}</div>{cancel}"
            f"<p class=\"mute mono\">cgscan {_e(' '.join(rec.get('argv') or []))}</p>"
            f"<pre>{_e(log) or '(no output yet)'}</pre>")
    return page(f"job {job_id}", body, refresh=2 if running else None)


# --- server ---------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "cgscan"
    sys_version = ""

    # Set by make_server.
    token: str = ""
    csrf: str = ""
    root: Path = Path(".")
    allowed_hosts: frozenset = frozenset()
    allowed_origins: frozenset = frozenset()
    runner: jb.Runner | None = None
    mounts_fn = staticmethod(windows_mounts)

    def log_message(self, fmt, *args):  # quiet, and never log tokens
        path = urlsplit(self.path).path
        sys.stderr.write(f"{self.address_string()} {self.command} {path} {args[1] if len(args) > 1 else ''}\n")

    def _send(self, status: int, body: str = "", ctype: str = "text/html; charset=utf-8",
              extra: dict | None = None):
        data = body.encode("utf-8")
        self.send_response(status)
        for k, v in {"Content-Type": ctype, "Content-Length": str(len(data)),
                     "Content-Security-Policy": CSP, "X-Frame-Options": "DENY",
                     "X-Content-Type-Options": "nosniff",
                     # same-origin, not no-referrer: with no-referrer browsers send
                     # "Origin: null" on form posts and the Origin check refuses them.
                     "Referrer-Policy": "same-origin",
                     "Cache-Control": "no-store", "Cross-Origin-Opener-Policy": "same-origin",
                     "Cross-Origin-Resource-Policy": "same-origin", **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _deny(self, status: int, why: str):
        self._send(status, page("Not allowed", f"<h1>{int(status)}</h1><p>{_e(why)}</p>"))

    def _redirect(self, location: str):
        self._send(HTTPStatus.SEE_OTHER, "", extra={"Location": location})

    def _cookie_ok(self) -> bool:
        cookies = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            cookies[k] = v
        return hmac.compare_digest(cookies.get(COOKIE, ""), self.token)

    def _host_ok(self) -> bool:
        return (self.headers.get("Host") or "").lower() in self.allowed_hosts

    # GET ----------------------------------------------------------
    def do_GET(self):
        if not self._host_ok():
            return self._deny(HTTPStatus.MISDIRECTED_REQUEST, "Unexpected Host header.")
        url = urlsplit(self.path)
        if not self._cookie_ok():
            tok = (parse_qs(url.query).get("token") or [""])[0]
            if tok and hmac.compare_digest(tok, self.token):
                return self._send(HTTPStatus.SEE_OTHER, "", extra={
                    "Location": url.path or "/",
                    "Set-Cookie": f"{COOKIE}={self.token}; HttpOnly; SameSite=Strict; Path=/"})
            return self._deny(HTTPStatus.FORBIDDEN, "Open the link that `serve` printed when it started.")
        parts = [unquote(p) for p in url.path.split("/") if p]
        try:
            if not parts:
                return self._send(HTTPStatus.OK, cases_page(self.root, self.csrf, self.mounts_fn()))
            if parts[0] == "case" and len(parts) >= 2:
                case = resolve_case(self.root, parts[1])
                if case is None:
                    return self._deny(HTTPStatus.NOT_FOUND, "No such case.")
                if len(parts) == 2:
                    return self._send(HTTPStatus.OK, report_page(case, self.csrf, self.mounts_fn()))
                if parts[2:] == ["files"]:
                    return self._send(HTTPStatus.OK, files_page(case))
                if parts[2] == "file" and len(parts) > 3:
                    f = resolve_file(case, "/".join(parts[3:]))
                    if f is None:
                        return self._deny(HTTPStatus.NOT_FOUND, "No such file.")
                    return self._send(HTTPStatus.OK, file_page(case, f))
                if parts[2] == "job" and len(parts) == 4:
                    html = job_page(case, parts[3], self.csrf)
                    if html is None:
                        return self._deny(HTTPStatus.NOT_FOUND, "No such job.")
                    return self._send(HTTPStatus.OK, html)
            return self._deny(HTTPStatus.NOT_FOUND, "Not found.")
        except Exception as e:
            sys.stderr.write(f"error serving {url.path}: {type(e).__name__}: {e}\n")
            return self._deny(HTTPStatus.INTERNAL_SERVER_ERROR, "Something went wrong; see the terminal.")

    do_HEAD = do_GET

    # POST ---------------------------------------------------------
    def _read_form(self) -> dict | None:
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        try:
            n = int(self.headers.get("Content-Length") or "0")
        except ValueError:
            return None
        if ctype != "application/x-www-form-urlencoded" or not 0 < n <= MAX_FORM:
            return None
        raw = self.rfile.read(n).decode("utf-8", "replace")
        return {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True, max_num_fields=32).items()}

    def do_POST(self):
        if not self._host_ok():
            return self._deny(HTTPStatus.MISDIRECTED_REQUEST, "Unexpected Host header.")
        if not self._cookie_ok():
            return self._deny(HTTPStatus.FORBIDDEN, "Not signed in.")
        if (self.headers.get("Origin") or "").lower() not in self.allowed_origins:
            return self._deny(HTTPStatus.FORBIDDEN, "Cross-site request refused.")
        form = self._read_form()
        if form is None:
            return self._deny(HTTPStatus.BAD_REQUEST, "Bad form.")
        if not hmac.compare_digest(form.get("csrf", ""), self.csrf):
            return self._deny(HTTPStatus.FORBIDDEN, "Form expired; reload the page and try again.")
        parts = [unquote(p) for p in urlsplit(self.path).path.split("/") if p]
        try:
            if parts == ["new"]:
                return self._new_case(form)
            if len(parts) >= 3 and parts[0] == "case":
                case = resolve_case(self.root, parts[1])
                if case is None:
                    return self._deny(HTTPStatus.NOT_FOUND, "No such case.")
                if parts[2:] == ["scan"]:
                    return self._scan(case, form)
                if parts[2:] == ["report"]:
                    job = self.runner.start(case, jb.build_report(case))
                    return self._redirect(f"/case/{_q(case.name)}/job/{_q(job.id)}")
                if len(parts) == 5 and parts[2] == "job" and parts[4] == "cancel":
                    try:
                        self.runner.cancel(parts[3])
                    except jb.JobError as e:
                        return self._deny(HTTPStatus.CONFLICT, str(e))
                    return self._redirect(f"/case/{_q(case.name)}/job/{_q(parts[3])}")
            return self._deny(HTTPStatus.NOT_FOUND, "Not found.")
        except jb.JobError as e:
            return self._deny(HTTPStatus.CONFLICT, str(e))
        except Exception as e:
            sys.stderr.write(f"error handling POST {self.path}: {type(e).__name__}: {e}\n")
            return self._deny(HTTPStatus.INTERNAL_SERVER_ERROR, "Something went wrong; see the terminal.")

    def _scan_job(self, case: Path, form: dict):
        """Validate a scan form; returns (built job, secrets) or raises JobError."""
        mounts = self.mounts_fn()
        m = find_mount(mounts, form.get("volume", ""))
        if m is None:
            raise jb.JobError("Pick one of the mounted Windows volumes listed.")
        if m["rw"] and form.get("allow_rw") != "1":
            raise jb.JobError("That volume is mounted read-write. Tick the read-write box to scan it, "
                              "or remount it read-only.")
        secret = {}
        if form.get("quarantine") == "1":
            pw, pw2 = form.get("password", ""), form.get("password2", "")
            if len(pw) < MIN_PASS:
                raise jb.JobError(f"The archive password needs at least {MIN_PASS} characters.")
            if pw != pw2:
                raise jb.JobError("The two passwords don't match.")
            secret = {"CGSCAN_QUARANTINE_PASS": pw}
        built = jb.build_scan(case, Path(m["path"]), autoruns_only=form.get("depth") != "full",
                              quarantine=bool(secret), allow_rw=m["rw"])
        return built, secret

    def _scan(self, case: Path, form: dict):
        built, secret = self._scan_job(case, form)
        job = self.runner.start(case, built, secrets_env=secret)
        return self._redirect(f"/case/{_q(case.name)}/job/{_q(job.id)}")

    def _new_case(self, form: dict):
        name = form.get("case", "").strip()
        if not CASE_NAME.match(name):
            raise jb.JobError("Case names are 1-64 letters, digits, dots, dashes or underscores, "
                              "starting with a letter or digit.")
        case = self.root / name
        if case.exists() or case.is_symlink():
            raise jb.JobError("A case with that name already exists.")
        built, secret = self._scan_job(case, form)   # validate before creating anything
        case.mkdir(mode=0o700)
        job = self.runner.start(case, built, secrets_env=secret)
        return self._redirect(f"/case/{_q(name)}/job/{_q(job.id)}")

    def _not_allowed(self):
        self._deny(HTTPStatus.METHOD_NOT_ALLOWED, "Not allowed.")

    do_PUT = do_DELETE = do_PATCH = _not_allowed


def make_server(root: Path, port: int = DEFAULT_PORT, token: str | None = None, *,
                runner: jb.Runner | None = None, mounts_fn=None) -> tuple[ThreadingHTTPServer, str]:
    root = Path(root).resolve()
    token = token or secrets.token_urlsafe(32)
    httpd = ThreadingHTTPServer((BIND, port), Handler)
    real_port = httpd.server_address[1]
    attrs = {
        "token": token, "csrf": secrets.token_urlsafe(32), "root": root,
        "allowed_hosts": frozenset({f"127.0.0.1:{real_port}", f"localhost:{real_port}"}),
        "allowed_origins": frozenset({f"http://127.0.0.1:{real_port}", f"http://localhost:{real_port}"}),
        "runner": runner or jb.Runner(root / LOCK_DIR),
    }
    if mounts_fn is not None:
        attrs["mounts_fn"] = staticmethod(mounts_fn)
    httpd.RequestHandlerClass = type("BoundHandler", (Handler,), attrs)
    httpd.daemon_threads = True
    return httpd, f"http://127.0.0.1:{real_port}/?token={token}"


def cli_main(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="cgscan serve", description="local web UI for case folders")
    ap.add_argument("--case-root", type=Path, required=True, help="folder holding one sub-folder per case")
    ap.add_argument("--port", type=int, default=DEFAULT_PORT, help="0 picks a free port")
    args = ap.parse_args(argv)
    if not args.case_root.is_dir():
        print(f"error: not a folder: {args.case_root}", file=sys.stderr)
        return 2
    try:
        httpd, url = make_server(args.case_root, args.port)
    except OSError as e:
        print(f"error: can't listen on {BIND}:{args.port}: {e}", file=sys.stderr)
        return 2
    print(f"cybergrind-scanner UI, only reachable from this machine.\n"
          f"Open: {url}\nThe link works until you stop this with Ctrl+C. Don't share it.\n"
          f"Jobs keep running if you close the browser; stopping serve doesn't stop them either.",
          file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
