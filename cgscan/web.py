"""Local web UI. Roadmap step 6, first half: read-only.

`cgscan.cli serve --case-root ~/cases` serves the case folders under one
root: a list of cases, each case's report, and its plain-text records and
logs. It can't change anything yet: there is no POST handler at all.

Locked down on purpose, because a browser is a hostile neighbour:

* Listens on 127.0.0.1 only. There is no option to bind anywhere else; for
  remote use, tunnel with `ssh -L PORT:127.0.0.1:PORT host`.
* A random token per run, printed once. The first request must carry it in
  the URL; it is then moved into an HttpOnly, SameSite=Strict cookie and the
  URL is redirected without it, so it doesn't sit in browser history.
* The Host header must be 127.0.0.1:PORT or localhost:PORT, which stops DNS
  rebinding (a web page pointing its own hostname at 127.0.0.1).
* Every response forbids framing, MIME sniffing, referrers and caching, and
  carries a CSP with no scripts, no images and no network.
* Case names and file names are checked against what is actually in the case
  root (no "..", no symlinks), and every value from a case is HTML-escaped.
"""
from __future__ import annotations
import hmac
import json
import os
import secrets
import sys
from datetime import datetime, timezone
from html import escape
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

from cgscan import report as rp

BIND = "127.0.0.1"
DEFAULT_PORT = 8742
COOKIE = "cgscan_session"
CSP = "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"
VIEWABLE = (".json", ".jsonl")
MAX_VIEW = 5 * 1024 * 1024


def _e(v) -> str:
    return escape("" if v is None else str(v), quote=True)


# --- what's in the case root ---------------------------------------------------

def is_case_dir(p: Path) -> bool:
    return (p.is_dir() and not p.is_symlink() and not p.name.startswith(".")
            and (any(p.glob("scan-*.json")) or any(p.glob("remediate-*.json"))))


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
        out.append({
            "name": p.name,
            "computer": s["system"].get("computer_name"),
            "windows": " ".join(x for x in (s["system"].get("windows"), s["system"].get("version")) if x),
            "malware": sum(1 for f in s["findings"] if f["verdict"] == "Malware"),
            "removed": sum(1 for f in s["findings"] if f["status"].startswith("removed")),
            "changes": len(s["done_actions"]),
            "updated": datetime.fromtimestamp(latest, timezone.utc).isoformat(timespec="seconds"),
        })
    return out


def resolve_case(root: Path, name: str) -> Path | None:
    """The case folder called name, only if it's a real direct child."""
    if not name or "/" in name or "\\" in name or name in (".", "..") or name.startswith("."):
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
        if p.is_symlink() or not p.is_file():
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


# --- pages ----------------------------------------------------------------------

STYLE = """
*{box-sizing:border-box}body{font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:#1d2330;margin:0}
header{background:#1d2330;color:#fff;padding:10px 24px}header a{color:#fff;text-decoration:none;font-weight:600}
main{max-width:1000px;margin:0 auto;padding:24px}h1{font-size:22px;margin:0 0 14px}
table{width:100%;border-collapse:collapse;font-size:14px}th,td{text-align:left;padding:7px 8px;border-bottom:1px solid #d9dde6;vertical-align:top}
th{color:#5b6478;font-weight:600}a{color:#1a4fb3}.mute{color:#5b6478}.bad{color:#b3261e;font-weight:600}
.mono,pre{font:12px/1.45 ui-monospace,SFMono-Regular,Menlo,Consolas,monospace}
pre{background:#f6f7f9;border:1px solid #d9dde6;border-radius:6px;padding:12px;white-space:pre-wrap;word-break:break-all}
.note{background:#f6f7f9;border:1px solid #d9dde6;border-radius:8px;padding:10px 14px;margin:0 0 16px}
"""


def page(title: str, body: str) -> str:
    return (f"<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            f"<title>{_e(title)} · cybergrind-scanner</title><style>{STYLE}</style></head><body>"
            f"<header><a href=\"/\">cybergrind-scanner</a> <span class=\"mute\">· local</span></header>"
            f"<main>{body}</main></body></html>")


def cases_page(root: Path) -> str:
    cases = list_cases(root)
    rows = []
    for c in cases:
        link = f"<a href=\"/case/{quote(c['name'], safe='')}\">{_e(c['name'])}</a>"
        if "error" in c:
            rows.append(f"<tr><td>{link}</td><td colspan=\"5\" class=\"bad\">{_e(c['error'])}</td></tr>")
            continue
        mal = f"<span class=\"bad\">{c['malware']}</span>" if c["malware"] else "0"
        rows.append(f"<tr><td>{link}</td><td>{_e(c['computer'] or '-')}<br><span class=\"mute\">"
                    f"{_e(c['windows'])}</span></td><td>{mal}</td><td>{c['removed']}</td>"
                    f"<td>{c['changes']}</td><td class=\"mute\">{_e(c['updated'])}</td></tr>")
    body = (f"<h1>Cases</h1><p class=\"mute\">Case root: <span class=\"mono\">{_e(root)}</span></p>")
    if not rows:
        body += ("<div class=\"note\">No cases yet. Run a scan with "
                 "<span class=\"mono\">--case " + _e(root / "NAME") + "</span> and it appears here.</div>")
    else:
        body += ("<table><tr><th>Case</th><th>Computer</th><th>Malware</th><th>Removed</th>"
                 "<th>Changes</th><th>Last activity</th></tr>" + "".join(rows) + "</table>")
    return page("Cases", body)


def report_page(case: Path) -> str:
    html = rp.render(rp.summarise(rp.load_case(case)), case_name=case.name)
    nav = (f"<p class=\"sub\"><a href=\"/\">All cases</a> · "
           f"<a href=\"/case/{quote(case.name, safe='')}/files\">Records and logs</a></p>")
    return html.replace("<main>", "<main>" + nav, 1)


def files_page(case: Path) -> str:
    q = quote(case.name, safe="")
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
    if f.suffix in (".json", ".jsonl"):
        try:
            if f.suffix == ".json":
                text = json.dumps(json.loads(text), indent=2)
            else:
                text = "\n".join(json.dumps(json.loads(l)) for l in text.splitlines() if l.strip())
        except ValueError:
            pass
    q = quote(case.name, safe="")
    body = (f"<p><a href=\"/case/{q}/files\">Back to files</a></p>"
            f"<h1 class=\"mono\">{_e(f.relative_to(case).as_posix())}</h1><pre>{_e(text)}</pre>")
    return page(f.name, body)


# --- server ---------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    server_version = "cgscan"
    sys_version = ""

    # Set by make_server.
    token: str = ""
    root: Path = Path(".")
    allowed_hosts: frozenset = frozenset()

    def log_message(self, fmt, *args):  # quiet, and never log tokens
        path = urlsplit(self.path).path
        sys.stderr.write(f"{self.address_string()} {self.command} {path} {args[1] if len(args) > 1 else ''}\n")

    def _send(self, status: int, body: str = "", ctype: str = "text/html; charset=utf-8",
              extra: dict | None = None):
        data = body.encode("utf-8")
        self.send_response(status)
        for k, v in {"Content-Type": ctype, "Content-Length": str(len(data)),
                     "Content-Security-Policy": CSP, "X-Frame-Options": "DENY",
                     "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer",
                     "Cache-Control": "no-store", "Cross-Origin-Opener-Policy": "same-origin",
                     "Cross-Origin-Resource-Policy": "same-origin", **(extra or {})}.items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _deny(self, status: int, why: str):
        self._send(status, page("Not allowed", f"<h1>{status}</h1><p>{_e(why)}</p>"))

    def _authorised(self, url) -> bool | None:
        """True if the cookie is right; None after handling a token login."""
        cookies = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            k, _, v = part.strip().partition("=")
            cookies[k] = v
        if hmac.compare_digest(cookies.get(COOKIE, ""), self.token):
            return True
        tok = (parse_qs(url.query).get("token") or [""])[0]
        if tok and hmac.compare_digest(tok, self.token):
            self._send(HTTPStatus.SEE_OTHER, "", extra={
                "Location": url.path or "/",
                "Set-Cookie": f"{COOKIE}={self.token}; HttpOnly; SameSite=Strict; Path=/"})
            return None
        return False

    def do_GET(self):
        host = (self.headers.get("Host") or "").lower()
        if host not in self.allowed_hosts:
            return self._deny(HTTPStatus.MISDIRECTED_REQUEST, "Unexpected Host header.")
        url = urlsplit(self.path)
        auth = self._authorised(url)
        if auth is None:
            return
        if not auth:
            return self._deny(HTTPStatus.FORBIDDEN, "Open the link that `serve` printed when it started.")
        parts = [unquote(p) for p in url.path.split("/") if p]
        try:
            if not parts:
                return self._send(HTTPStatus.OK, cases_page(self.root))
            if parts[0] == "case" and len(parts) >= 2:
                case = resolve_case(self.root, parts[1])
                if case is None:
                    return self._deny(HTTPStatus.NOT_FOUND, "No such case.")
                if len(parts) == 2:
                    return self._send(HTTPStatus.OK, report_page(case))
                if parts[2:] == ["files"]:
                    return self._send(HTTPStatus.OK, files_page(case))
                if parts[2] == "file" and len(parts) > 3:
                    f = resolve_file(case, "/".join(parts[3:]))
                    if f is None:
                        return self._deny(HTTPStatus.NOT_FOUND, "No such file.")
                    return self._send(HTTPStatus.OK, file_page(case, f))
            return self._deny(HTTPStatus.NOT_FOUND, "Not found.")
        except Exception as e:
            sys.stderr.write(f"error serving {url.path}: {type(e).__name__}: {e}\n")
            return self._deny(HTTPStatus.INTERNAL_SERVER_ERROR, "Something went wrong; see the terminal.")

    do_HEAD = do_GET

    def _no_writes(self):
        self._deny(HTTPStatus.METHOD_NOT_ALLOWED, "This UI is read-only.")

    do_POST = do_PUT = do_DELETE = do_PATCH = _no_writes


def make_server(root: Path, port: int = DEFAULT_PORT, token: str | None = None) -> tuple[ThreadingHTTPServer, str]:
    root = Path(root).resolve()
    token = token or secrets.token_urlsafe(32)
    httpd = ThreadingHTTPServer((BIND, port), Handler)
    real_port = httpd.server_address[1]
    handler = type("BoundHandler", (Handler,), {
        "token": token, "root": root,
        "allowed_hosts": frozenset({f"127.0.0.1:{real_port}", f"localhost:{real_port}"}),
    })
    httpd.RequestHandlerClass = handler
    httpd.daemon_threads = True
    return httpd, f"http://127.0.0.1:{real_port}/?token={token}"


def cli_main(argv: list[str]) -> int:
    import argparse
    ap = argparse.ArgumentParser(prog="cgscan serve", description="local, read-only web UI for case folders")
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
    print(f"cybergrind-scanner UI (read-only), only reachable from this machine.\n"
          f"Open: {url}\nThe link works until you stop this with Ctrl+C. Don't share it.",
          file=sys.stderr)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
