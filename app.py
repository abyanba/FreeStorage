"""FreeStorage: see what fills your drive. Run: python app.py"""
import ctypes
import functools
import gzip
import json
import os
import secrets
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import analyze
import clean

HERE = Path(__file__).parent
SCANS = HERE / "data" / "scans"  # one <time>.json.gz per scan
HOME = os.path.expanduser("~")
PORT = 8777
TOKEN = secrets.token_urlsafe(24)
WIZTREE = next((p for p in (Path(os.environ.get(v, "")) / "WizTree" / "WizTree64.exe" for v in ("ProgramFiles", "ProgramFiles(x86)")) if p.is_file()), None)

lock = threading.Lock()
state = {"stage": None, "started": 0, "error": None}  # stage: None | "reading" | "sorting" | "cleaning"
plans = {}  # the last reviewed clean-up, waiting for a yes
progress = None  # the clean-up that is running, or the last one
history = clean.History(HERE / "data" / "history.jsonl")
scan = None
rules = analyze.Rules(HOME)


def scan_ids():
    """Times of the saved scans, newest first."""
    return sorted((int(f.name.split(".")[0]) for f in SCANS.glob("*.json.gz") if f.name.split(".")[0].isdigit()), reverse=True)


def scan_file(when):
    return SCANS / f"{when}.json.gz"


@functools.lru_cache(maxsize=1)
def load_scan(when):
    with gzip.open(scan_file(when), "rt", encoding="utf-8") as f:
        return json.load(f)


def save_scan(result):
    SCANS.mkdir(parents=True, exist_ok=True)
    file = scan_file(int(result["scanned"]))
    part = file.with_suffix(".part")
    with gzip.open(part, "wt", encoding="utf-8", compresslevel=3) as f:
        json.dump(result, f)
    part.replace(file)
    # Keep the two newest, then the last one of each day, 12 in all (about 2 MB each).
    ids, keep, days = scan_ids(), [], set()
    for n, when in enumerate(ids):
        day = time.strftime("%Y-%m-%d", time.localtime(when))
        if n < 2 or day not in days:
            keep.append(when)
        days.add(day)
    for when in set(ids) - set(keep[:12]):
        scan_file(when).unlink(missing_ok=True)


def changes(since):
    old = load_scan(since)
    result = analyze.compare(old, scan, rules, HOME)
    cleaned, now_gone = {e["path"].lower() for e in history.read() if old["scanned"] < e.get("time", 0) <= scan["scanned"] and e["result"] in ("deleted", "recycled")}, gone()
    for i in result["grew"] + result["shrank"]:
        i["cleaned"] = i["delta"] < 0 and any(clean.is_gone(i["path"], {p}) or p.startswith(i["path"].lower() + "\\") for p in cleaned)
        i["missing"] = i.pop("gone")
        i |= cleanable(i["path"], now_gone)
        if i["rest"] or i["missing"]:
            i["can"] = False
    return result | {"since": since, "until": scan["scanned"]}


def run_scan():
    global scan, rules
    # A plain folder on purpose: tempfile's private ones block us from reading what the admin WizTree writes.
    work = HERE / "data" / "scan"
    try:
        shutil.rmtree(work, ignore_errors=True)
        work.mkdir(parents=True)
        out = work / "scan.csv"
        # WizTree run normally restarts itself as admin and returns at once, so start it as admin and wait for that one.
        quote = lambda s: "'" + str(s).replace("'", "''") + "'"
        args = f'"C:" /export="{out}" /admin=1 /sortby=0 /exportalldates=1'
        command = f"$ErrorActionPreference='Stop'; Start-Process -FilePath {quote(WIZTREE)} -ArgumentList {quote(args)} -Verb RunAs -Wait"
        ran = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", command], timeout=900, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if ran.returncode:
            raise RuntimeError("The scan needs permission to read the drive. Scan again and choose Yes when Windows asks to allow WizTree.")
        if not out.is_file():
            raise RuntimeError("WizTree closed without finishing the scan. Close any open WizTree window, then scan again.")
        state["stage"] = "sorting"
        result = analyze.analyze(out, HOME) | {"scanned": time.time()}
        save_scan(result)
        scan, rules = result, analyze.Rules(HOME)
    except subprocess.TimeoutExpired:
        state["error"] = "The scan took longer than 15 minutes, so it was stopped. Close WizTree if it is open, then scan again."
    except Exception as e:
        state["error"] = f"The scan failed: {e}" if isinstance(e, OSError) else str(e)
    finally:
        shutil.rmtree(work, ignore_errors=True)  # the export lists every file on the drive, so don't keep it
        state["stage"] = None


def gone():
    """Paths cleaned after the scan was made, so the screen doesn't offer them again."""
    return {e["path"].lower() for e in history.read() if e.get("time", 0) > scan["scanned"] and e["result"] in ("deleted", "recycled", "kept")}


def run_clean(items):
    try:
        clean.clean(items, HOME, history, progress)
    except Exception as e:
        progress["error"] = f"Cleaning stopped: {e}"
    finally:
        progress["finished"] = True
        state["stage"] = None


def overview():
    out = {"stage": state["stage"], "error": state["error"], "elapsed": time.time() - state["started"] if state["stage"] else 0, "wiztree": bool(WIZTREE), "scan": None}
    if scan:
        out["scan"] = {k: scan[k] for k in ("root", "capacity", "free", "used", "unlisted", "files", "categories", "advice", "scanned")}
        cleaned = gone()
        out["scan"]["advice"] = [a | cleanable(a["path"], cleaned) for a in scan["advice"]]
        out["scan"]["safe"] = analyze.safe_total([a for a in out["scan"]["advice"] if not a["gone"]])
        out["scan"]["changed"] = bool(cleaned)
        out["earlier"] = [i for i in scan_ids() if i < int(scan["scanned"])]
    out["cleaning"] = progress
    return out


def cleanable(path, cleaned):
    method, reason = clean.method_for(rules, path)
    return {"can": bool(method), "method": method, "why": reason, "gone": clean.is_gone(path, cleaned)}


def projects():
    """Projects with what can be rebuilt in each, or None for scans made before projects were recorded."""
    if "projects" not in scan:
        return {"items": None}
    items, cleaned = [], gone()
    for p in scan["projects"]:
        whole = cleanable(p["path"], cleaned)
        if whole["gone"]:
            continue
        parts = [q | cleanable(q["path"], cleaned) for q in p["parts"]]
        items.append(p | whole | {"name": analyze.split(p["path"])[1], "size": max(0, p["size"] - sum(q["size"] for q in parts if q["gone"])),
                                  "parts": [q for q in parts if q["can"] and not q["gone"]]})
    return {"items": items}


def biggest():
    items, cleaned = [], gone()
    for path, size, modified in scan["biggest"]:
        rule, _ = rules.nearest(path)
        items.append({"name": analyze.split(path)[1], "path": path, "size": size, "modified": modified, "folder": False,
                      "verdict": rule["verdict"] if rule else None, "title": rule["title"] if rule else None, **cleanable(path, cleaned)})
    return {"items": items}


def known(path):
    parent, name = analyze.split(path)
    return path == scan["root"] or any(c[0] == name for c in scan["children"].get(parent, []))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, kind="application/json"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Security-Policy", "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
        self.end_headers()
        self.wfile.write(data)

    def allowed(self, api):
        # Host check stops other sites reaching us through DNS tricks; the token stops them calling the API.
        if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
            return False
        return not api or secrets.compare_digest(self.headers.get("X-Token", "").encode("utf-8", "replace"), TOKEN.encode())

    def body(self):
        return self.rfile.read(min(int(self.headers.get("Content-Length") or 0), 1 << 20)).decode("utf-8", "replace")

    def do_GET(self):
        url = urlparse(self.path)
        if not self.allowed(url.path != "/"):
            return self.reply(403, {"error": "Not allowed"})
        if url.path == "/":
            return self.reply(200, (HERE / "index.html").read_bytes().replace(b"{{TOKEN}}", TOKEN.encode()), "text/html")
        if url.path == "/api/overview":
            return self.reply(200, overview())
        if scan and url.path == "/api/biggest":
            return self.reply(200, biggest())
        if scan and url.path == "/api/projects":
            return self.reply(200, projects())
        if scan and url.path == "/api/folder":
            path = parse_qs(url.query).get("path", [scan["root"]])[0]
            if known(path):
                view, cleaned = analyze.folder_view(scan, rules, path), gone()
                view["items"] = [i | cleanable(i["path"], cleaned) for i in view["items"]]
                return self.reply(200, view)
        if scan and url.path == "/api/changes":
            since = parse_qs(url.query).get("since", [""])[0]
            if since not in map(str, scan_ids()):
                return self.reply(404, {"error": "That scan is no longer saved."})
            try:
                return self.reply(200, changes(int(since)))
            except (OSError, EOFError, ValueError, KeyError):
                return self.reply(500, {"error": "That scan couldn't be read. Choose another one."})
        if scan and url.path == "/api/goal":
            need = parse_qs(url.query).get("bytes", [""])[0]
            if not (need.isascii() and need.isdigit() and 0 < int(need) <= scan["capacity"]):
                return self.reply(400, {"error": f"Enter an amount between 1 and {scan['capacity'] >> 30} GB."})
            cleaned = gone()
            return self.reply(200, clean.suggest([a | cleanable(a["path"], cleaned) for a in scan["advice"]], int(need)) | {"need": int(need)})
        if url.path == "/api/history":
            return self.reply(200, {"items": history.read()[:200]})
        self.reply(404, {"error": "That folder isn't in the last scan."})

    def do_POST(self):
        if not self.allowed(True):
            return self.reply(403, {"error": "Not allowed"})
        if self.path == "/api/scan":
            if not WIZTREE:
                return self.reply(400, {"error": "Install WizTree first, then restart FreeStorage."})
            with lock:
                if not state["stage"]:
                    state.update(stage="reading", started=time.time(), error=None)
                    threading.Thread(target=run_scan, daemon=True).start()
            return self.reply(200, overview())
        if self.path == "/api/open" and scan:
            path = self.body()
            if known(path) and os.path.exists(path + "\\" if path.endswith(":") else path):
                # Explorer needs this exact quoting. Windows paths can't contain quotes, and known() only passes scanned paths.
                subprocess.Popen(f'explorer.exe /select,"{path}"')
                return self.reply(200, {})
            return self.reply(404, {"error": "That item is no longer there. Scan again to refresh."})
        if self.path == "/api/open-bin":
            subprocess.Popen(["explorer.exe", "shell:RecycleBinFolder"])
            return self.reply(200, {})
        if self.path == "/api/preview" and scan:
            try:
                paths = json.loads(self.body())
                assert isinstance(paths, list) and all(isinstance(p, str) for p in paths)
            except (ValueError, AssertionError):
                return self.reply(400, {"error": "That selection couldn't be read."})
            result = clean.plan(scan, rules, paths, gone())
            key = secrets.token_urlsafe(12)
            plans.clear()
            plans[key] = (scan["scanned"], result["items"])
            return self.reply(200, result | {"id": key})
        if self.path == "/api/clean" and scan:
            # Only runs a list the person has just reviewed, exactly as shown, and only once.
            with lock:
                made, items = plans.pop(self.body(), (None, None))
                if not items or made != scan["scanned"]:
                    return self.reply(409, {"error": "This list is out of date. Review your selection again."})
                if state["stage"]:
                    return self.reply(409, {"error": "Wait for the current scan or clean-up to finish."})
                global progress
                progress = {"total": len(items), "current": items[0]["title"], "results": [], "finished": False, "error": None}
                state.update(stage="cleaning", started=time.time(), error=None)
                threading.Thread(target=run_clean, args=(items,)).start()  # not a daemon: quitting waits for the current clean-up
            return self.reply(200, overview())
        self.reply(404, {"error": "Not found"})


def app_window():
    """The handle of our Edge window, or None."""
    user32, found = ctypes.windll.user32, []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def look(hwnd, _):
        title, kind = ctypes.create_unicode_buffer(64), ctypes.create_unicode_buffer(64)
        user32.GetWindowTextW(ctypes.c_void_p(hwnd), title, 64)
        user32.GetClassNameW(ctypes.c_void_p(hwnd), kind, 64)
        if title.value == "FreeStorage" and kind.value.startswith("Chrome_WidgetWin") and user32.IsWindowVisible(ctypes.c_void_p(hwnd)):
            found.append(hwnd)
        return True

    user32.EnumWindows(look, None)
    return ctypes.c_void_p(found[0]) if found else None


def open_window(url):
    """Show the app maximized, reusing its window if there is one. Returns False if it had to open in a normal browser tab."""
    window = app_window()
    if not window:
        edge = shutil.which("msedge") or next((p for p in (rf"{os.environ.get(v, '')}\Microsoft\Edge\Application\msedge.exe" for v in ("ProgramFiles(x86)", "ProgramFiles")) if os.path.isfile(p)), None)
        if not edge:
            webbrowser.open(url)
            return False
        subprocess.Popen([edge, f"--app={url}", "--start-maximized"])
        for _ in range(150):  # up to 30 seconds
            time.sleep(0.2)
            if window := app_window():
                break
        else:
            return False
    ctypes.windll.user32.ShowWindow(window, 3)  # maximize: Edge ignores --start-maximized when it is already running
    ctypes.windll.user32.SetForegroundWindow(window)
    return True


def message(text):
    ctypes.windll.user32.MessageBoxW(None, text, "FreeStorage", 0x40000)  # stays on top


def quit_with_window(server, url):
    """There is no terminal to close, so closing the window ends the app, once any scan or clean-up is done."""
    if open_window(url):
        missing = 0
        while missing < 3 or state["stage"]:  # a page that reloads can lose its title for a moment
            missing = 0 if app_window() else missing + 1
            time.sleep(0.5)
    else:
        message("FreeStorage is open in your browser.\n\nChoose OK when you are done, to quit it.")
        while state["stage"]:
            time.sleep(0.5)
    server.shutdown()


class Server(ThreadingHTTPServer):
    allow_reuse_address = False  # on Windows, reuse would let two copies share the port


if __name__ == "__main__":
    if not sys.stderr:  # started without a terminal, so show crashes in a message instead
        sys.excepthook = lambda kind, error, trace: message(f"FreeStorage couldn't start.\n\n{kind.__name__}: {error}")
    port = int(os.environ.get("PORT", PORT))
    url = f"http://127.0.0.1:{port}/"
    show = "--no-window" not in sys.argv
    try:
        server = Server(("127.0.0.1", port), Handler)
    except OSError:  # already running
        if show:
            open_window(url)
        print(f"FreeStorage is already open at {url}")
        sys.exit()
    first = HERE / "data" / "last-scan.json.gz"  # where the first version kept its only scan
    if first.is_file():
        SCANS.mkdir(parents=True, exist_ok=True)
        first.replace(scan_file(int(first.stat().st_mtime)))
    for when in scan_ids():
        try:
            scan = load_scan(when)
            break
        except (OSError, EOFError, ValueError):
            print("A saved scan couldn't be read, so it was skipped.")
    print(f"FreeStorage is running at {url}")
    if show:
        threading.Thread(target=quit_with_window, args=(server, url), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
