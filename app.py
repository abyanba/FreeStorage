"""FreeStorage: see what fills your drive. Run: python app.py"""
import ctypes
import functools
import gzip
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
import threading
import time
import webbrowser
import zlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import analyze
import apps
import clean
import duplicates
import settings

HERE = Path(__file__).parent
SCANS = HERE / "data" / "scans"  # one <time>.json.gz per scan
DUPLICATES = HERE / "data" / "duplicates.json"  # the last comparison
KEPT = HERE / "data" / "kept.json"  # what the person never wants to see suggested
CONFIG = HERE / "data" / "settings.json"
HOME = os.path.expanduser("~")
PORT = 8777
TOKEN = secrets.token_urlsafe(32)  # replaced by saved_key() when the app starts
WINDOWS = os.environ.get("SystemRoot", r"C:\Windows")
WIZTREE = next((p for p in (Path(os.environ.get(v, "")) / "WizTree" / "WizTree64.exe" for v in ("ProgramFiles", "ProgramFiles(x86)")) if p.is_file()), None)

lock = threading.Lock()
state = {"stage": None, "started": 0, "error": None}  # stage: None | "reading" | "sorting" | "cleaning" | "comparing"
plans = {}  # the last reviewed clean-up, waiting for a yes
progress = None  # the clean-up that is running, or the last one
comparing = {"done": 0, "total": 0, "stop": False}  # bytes read by the duplicate finder
history = clean.History(HERE / "data" / "history.jsonl")
scan = None
rules = analyze.Rules(HOME)
config = settings.DEFAULTS  # always replaced as a whole, so whoever holds it keeps what they started with


WINDOWS_SETTINGS = {"apps": "ms-settings:appsfeatures", "privacy": "ms-settings:privacy-general"}  # the only pages the app may open
SCAN_PARTS = {"root", "capacity", "free", "used", "unlisted", "files", "categories", "advice", "biggest", "sizes", "children", "scanned"}


def saved_key():
    """The key that opens the page. Other accounts on this laptop can reach the port, so only this account may read the file."""
    file = HERE / "data" / "key"
    try:
        key = file.read_text("ascii").strip()
        if len(key) >= 32:
            return key
    except (OSError, ValueError):
        pass
    key = secrets.token_urlsafe(32)
    try:
        file.parent.mkdir(exist_ok=True)
        file.write_text("", "ascii")
        # The folder may be shared with others, so close the file before the key goes in.
        subprocess.run([WINDOWS + r"\System32\icacls.exe", str(file), "/inheritance:r", "/grant:r", f"{os.environ['USERDOMAIN']}\\{os.environ['USERNAME']}:F"],
                       check=True, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        file.write_text(key, "ascii")
    except (OSError, KeyError, subprocess.CalledProcessError):
        pass  # then the key lasts until the app closes
    return key


def proof(challenge):
    """Shows that we know the key without giving it away."""
    return hmac.new(TOKEN.encode(), b"FreeStorage " + challenge.encode(), hashlib.sha256).hexdigest()


def is_ours(port):
    """Whether the program on this port is FreeStorage. Anything else must not be opened or told the key."""
    challenge, ask = secrets.token_urlsafe(16), http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        ask.request("GET", "/who?" + challenge)
        return hmac.compare_digest(ask.getresponse().read(1000), proof(challenge).encode())
    except (OSError, http.client.HTTPException):
        return False
    finally:
        ask.close()


def ps_quote(text):
    """A PowerShell string. PowerShell also ends strings at curly quotes, which folder names may hold."""
    return "'" + re.sub("(['\u2018\u2019\u201a\u201b])", r"\1\1", str(text)) + "'"


def scan_ids():
    """Times of the saved scans, newest first."""
    return sorted((int(f.name.split(".")[0]) for f in SCANS.glob("*.json.gz") if f.name.split(".")[0].isdigit()), reverse=True)


def scan_file(when):
    return SCANS / f"{when}.json.gz"


@functools.lru_cache(maxsize=1)
def load_scan(when):
    """Raises OSError or ValueError if the file is damaged or incomplete."""
    try:
        with gzip.open(scan_file(when), "rt", encoding="utf-8") as f:
            found = json.load(f)
    except (EOFError, zlib.error) as e:
        raise ValueError("damaged") from e
    if not isinstance(found, dict) or not SCAN_PARTS <= found.keys():
        raise ValueError("incomplete")
    return found


def save_scan(result):
    SCANS.mkdir(parents=True, exist_ok=True)
    file = scan_file(int(result["scanned"]))
    part = file.with_suffix(".part")
    try:
        with gzip.open(part, "wt", encoding="utf-8", compresslevel=3) as f:
            json.dump(result, f)
        part.replace(file)
    except OSError as e:
        part.unlink(missing_ok=True)
        raise RuntimeError(f"Your new scan is ready to use, but it couldn't be saved: {e.strerror}. Free up some space, then scan again to keep it.") from e
    # Keep the two newest, then the last one of each day, as many as the settings say (about 2 MB each).
    ids, keep, days = scan_ids(), [], set()
    for n, when in enumerate(ids):
        day = time.strftime("%Y-%m-%d", time.localtime(when))
        if n < 2 or day not in days:
            keep.append(when)
        days.add(day)
    for when in set(ids) - set(keep[:config["scans"]]):
        scan_file(when).unlink(missing_ok=True)


def changes(since):
    old = load_scan(since)
    result = analyze.compare(old, scan, rules, HOME, config["grew_min"] << 20)
    mine = kept()
    cleaned, now_gone = {e["path"].lower() for e in history.read() if old["scanned"] < e.get("time", 0) <= scan["scanned"] and e["result"] in ("deleted", "recycled")}, gone()
    for i in result["grew"] + result["shrank"]:
        i["cleaned"] = i["delta"] < 0 and any(clean.is_gone(i["path"], {p}) or p.startswith(i["path"].lower() + "\\") for p in cleaned)
        i["missing"] = i.pop("gone")
        i |= cleanable(i["path"], now_gone, mine)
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
        args = f'"C:" /export="{out}" /admin=1 /sortby=0 /exportalldates=1'
        command = f"$ErrorActionPreference='Stop'; Start-Process -FilePath {ps_quote(WIZTREE)} -ArgumentList {ps_quote(args)} -Verb RunAs -Wait"
        ran = subprocess.run([WINDOWS + r"\System32\WindowsPowerShell\v1.0\powershell.exe", "-NoProfile", "-NonInteractive", "-Command", command], timeout=900, capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
        if ran.returncode:
            raise RuntimeError("The scan needs permission to read the drive. Scan again and choose Yes when Windows asks to allow WizTree.")
        if not out.is_file():
            raise RuntimeError("WizTree closed without finishing the scan. Close any open WizTree window, then scan again.")
        state["stage"] = "sorting"
        result = analyze.analyze(out, HOME, config["look_min"] << 20, config["temp_days"]) | {"scanned": time.time()}
        scan, rules = result, analyze.Rules(HOME)  # before saving: on a full drive the scan is needed most
        save_scan(result)
    except subprocess.TimeoutExpired:
        state["error"] = "The scan took longer than 15 minutes, so it was stopped. Close WizTree if it is open, then scan again."
    except Exception as e:
        state["error"] = f"The scan failed: {e}" if isinstance(e, OSError) else str(e)
    finally:
        shutil.rmtree(work, ignore_errors=True)  # the export lists every file on the drive, so don't keep it
        state["stage"] = None


def start_scan():
    with lock:
        if not state["stage"]:
            state.update(stage="reading", started=time.time(), error=None)
            threading.Thread(target=run_scan, daemon=True).start()


def set_config(new):
    global config
    with lock:
        settings.save(CONFIG, config | new)
        config = config | new


def run_compare():
    try:
        found = duplicates.find(duplicates.candidates(scan, rules, lambda p: clean.method_for(rules, p, config)[0] in ("recycle", "delete"), config["copies_min"] << 20), comparing)
        if found:
            DUPLICATES.write_text(json.dumps(found | {"compared": time.time()}), "utf-8")
    except Exception as e:
        state["error"] = f"The comparison failed: {e}"
    finally:
        state["stage"] = None


def saved_duplicates():
    """The last comparison as it was made, or None."""
    try:
        return json.loads(DUPLICATES.read_text("utf-8"))
    except (OSError, ValueError):
        return None


def current_duplicates():
    """The last comparison without copies that have since changed or gone."""
    found, cleaned = saved_duplicates(), gone()
    if not found:
        return {"sets": None}
    mine = kept()
    # A copy the person wants to keep is the one to keep. Others they want to keep aren't extra copies.
    sets = [([c for c in s if clean.is_gone(c["path"], mine)][:1] + [c for c in s if not clean.is_gone(c["path"], mine)]) for s in found["sets"]]
    sets = [[c for c in s if duplicates.unchanged(c) and known(c["path"]) and not clean.is_gone(c["path"], cleaned)] for s in sets]
    return found | {"sets": [[c | {"kept": clean.is_gone(c["path"], mine)} for c in s] for s in sets if len(s) > 1 and s[0]["size"] >= config["copies_min"] << 20]}


def gone():
    """Paths cleaned after the scan was made, so the screen doesn't offer them again."""
    return {e["path"].lower() for e in history.read() if e.get("time", 0) > scan["scanned"] and e["result"] in ("deleted", "recycled", "kept")}


def kept_list():
    """Paths the person chose to keep, as they were written in the scan."""
    try:
        found = json.loads(KEPT.read_text("utf-8"))
        return [p for p in found if isinstance(p, str) and p] if isinstance(found, list) else []
    except (OSError, ValueError, RecursionError):
        return []


def kept():
    return {p.lower() for p in kept_list()}


def keep(paths, on):
    """Add to the keep list, or take off it."""
    low = {p.lower() for p in paths}
    with lock:
        new = [p for p in kept_list() if p.lower() not in low] + (sorted(set(paths)) if on else [])
        KEPT.parent.mkdir(exist_ok=True)
        part = KEPT.with_suffix(".part")
        part.write_text(json.dumps(new), "utf-8")
        part.replace(KEPT)  # all or nothing, so a crash can't empty the list


def run_clean(items, choices):
    try:
        clean.clean(items, HOME, history, progress, choices)
    except Exception as e:
        progress["error"] = f"Cleaning stopped: {e}"
    finally:
        progress["finished"] = True
        state["stage"] = None


def overview():
    out = {"stage": state["stage"], "error": state["error"], "elapsed": time.time() - state["started"] if state["stage"] else 0, "wiztree": bool(WIZTREE), "scan": None,
           "config": config, "options": {k: {"default": d, "values": v} for k, (d, v) in settings.OPTIONS.items()}}
    if scan:
        out["scan"] = {k: scan[k] for k in ("root", "capacity", "free", "used", "unlisted", "files", "categories", "advice", "scanned")}
        # A group is one category's share of a folder, so its whole size goes along to explain the difference.
        out["scan"]["categories"] = [c | {"groups": [group_row(*g[:3]) for g in c["groups"]]} for c in scan["categories"]]
        cleaned, mine = gone(), kept_list()
        out["scan"]["advice"] = [a | cleanable(a["path"], cleaned, {p.lower() for p in mine}) for a in scan["advice"]]
        out["scan"]["safe"] = analyze.safe_total([a for a in out["scan"]["advice"] if not a["gone"] and not a["hidden"]])
        out["scan"]["kept"] = [{"path": p, "title": title_of(p), "size": size_of(p)} for p in mine]
        out["scan"]["changed"] = bool(cleaned)
        out["earlier"] = [i for i in scan_ids() if i < int(scan["scanned"])]
    out["cleaning"], out["comparing"] = progress, comparing
    return out


def cleanable(path, cleaned, mine):
    method, reason = clean.method_for(rules, path, config)
    group = clean.group_of(rules, path)
    if why := clean.kept_reason(path, mine):
        method, reason = None, why
    return {"can": bool(method), "method": method, "personal": bool(method) and group == "own", "chosen": group != "own" and config.get(group) == "bin", "why": reason, "gone": clean.is_gone(path, cleaned), "hidden": clean.is_gone(path, mine)}


def title_of(path):
    rule, owner = rules.nearest(path)
    return rule["title"] if rule and owner == path else analyze.split(path)[1]


def group_row(path, size, title):
    """A row of Overview: [path, this category's share of it, title, whole size]. Loose files that are nearly all one file go by that file's name."""
    if title == "Files in " + analyze.split(path)[1]:
        loose = [c for c in scan["children"].get(path, []) if not c[2]]  # largest first
        if loose and loose[0][1] >= 0.95 * size and sum(c[1] for c in loose) <= size:  # more would mean that some count as another category
            return [f"{path}\\{loose[0][0]}", loose[0][1], loose[0][0], loose[0][1]]
    return [path, size, title, size_of(path) or size]


def size_of(path):
    """Bytes in the last scan, or None if it wasn't there."""
    parent, name = analyze.split(path)
    return next((c[1] for c in scan["children"].get(parent, []) if c[0] == name), None)


def installed_apps():
    """Large apps and games with when they were last opened."""
    found, cleaned, mine = apps.listing(scan, HOME, least=config["apps_min"] << 20), gone(), kept()
    items = [i | cleanable(i["path"], cleaned, mine) for i in found["items"]]
    for i in items:
        i["whole"] = size_of(i["path"]) or i["size"]  # with the games and apps inside it that are listed on their own
        i["can"] = i["can"] and not i["how"]  # what has an uninstaller should be removed with it
    return found | {"items": [i for i in items if not i["gone"] and not i["hidden"]]}


def past():
    """The history, with what became of the items that went to the bin."""
    everything = history.read()
    items = everything[:200]
    now = clean.where_now(items)
    return {"items": [e | {"now": now.get(e["id"])} for e in items], "total": len(everything), "freed": sum(e.get("freed") or 0 for e in everything)}


def projects():
    """Projects with what can be rebuilt in each, or None for scans made before projects were recorded."""
    if "projects" not in scan:
        return {"items": None}
    items, cleaned, mine = [], gone(), kept()
    for p in scan["projects"]:
        whole = cleanable(p["path"], cleaned, mine)
        if whole["gone"] or whole["hidden"]:
            continue
        parts = [q | cleanable(q["path"], cleaned, mine) for q in p["parts"]]
        items.append(p | whole | {"name": analyze.split(p["path"])[1], "size": max(0, p["size"] - sum(q["size"] for q in parts if q["gone"])),
                                  "parts": [q for q in parts if q["can"] and not q["gone"]]})
    return {"items": items}


def biggest():
    items, cleaned, mine = [], gone(), kept()
    for path, size, modified in scan["biggest"]:
        rule, _ = rules.nearest(path)
        items.append({"name": analyze.split(path)[1], "path": path, "size": size, "modified": modified, "folder": False,
                      "verdict": rule["verdict"] if rule else None, "title": rule["title"] if rule else None, **cleanable(path, cleaned, mine)})
    return {"items": items}


def known(path):
    parent, name = analyze.split(path)
    return path == scan["root"] or any(c[0] == name for c in scan["children"].get(parent, []))


def path_list(body):
    """The paths in a request, or None if it isn't a list of paths."""
    try:
        paths = json.loads(body)
    except (ValueError, RecursionError):
        return None
    return paths if isinstance(paths, list) and all(isinstance(p, str) for p in paths) else None


class Handler(BaseHTTPRequestHandler):
    timeout = 60  # a connection that sends nothing is dropped

    def log_message(self, *args):
        pass

    def reply(self, code, body, kind="application/json", scripts="'none'"):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")  # the address holds the key
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("Content-Security-Policy", f"default-src 'none'; connect-src 'self'; script-src {scripts}; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def allowed(self, api):
        # Host check stops other sites reaching us through DNS tricks; the token stops them calling the API.
        if self.headers.get("Host") != f"127.0.0.1:{self.server.server_port}":
            return False
        return not api or secrets.compare_digest(self.headers.get("X-Token", "").encode("utf-8", "replace"), TOKEN.encode())

    def body(self):
        length = self.headers.get("Content-Length", "")
        return self.rfile.read(min(int(length), 1 << 20) if length.isascii() and length.isdigit() and len(length) < 10 else 0).decode("utf-8", "replace")

    def do_GET(self):
        self.answer(self.get)

    def do_POST(self):
        self.answer(self.post)

    def answer(self, handle):
        try:
            handle()
        except (ConnectionError, TimeoutError):
            pass  # the page went away
        except Exception as e:  # a dropped connection would look as if the app had stopped
            self.reply(500, {"error": f"Something went wrong ({type(e).__name__}). Scan again, or restart FreeStorage."})

    def get(self):
        url = urlparse(self.path)
        if not self.allowed(url.path not in ("/", "/who")):
            return self.reply(403, {"error": "Not allowed"})
        if url.path == "/who":
            return self.reply(200, proof(url.query[:100]).encode(), "text/plain")
        if url.path == "/":
            if not secrets.compare_digest(parse_qs(url.query).get("key", [""])[0].encode("utf-8", "replace"), TOKEN.encode()):
                return self.reply(403, b"<!doctype html><title>FreeStorage</title><p>To open FreeStorage, double-click FreeStorage.pyw.", "text/html")
            nonce = secrets.token_urlsafe(16)
            return self.reply(200, (HERE / "index.html").read_bytes().replace(b"{{TOKEN}}", TOKEN.encode()).replace(b"{{NONCE}}", nonce.encode()).replace(b"{{THEME}}", config["theme"].encode()), "text/html", f"'nonce-{nonce}'")
        if url.path == "/api/overview":
            return self.reply(200, overview())
        if scan and url.path == "/api/biggest":
            return self.reply(200, biggest())
        if scan and url.path == "/api/duplicates":
            return self.reply(200, current_duplicates())
        if scan and url.path == "/api/projects":
            return self.reply(200, projects())
        if scan and url.path == "/api/apps":
            return self.reply(200, installed_apps())
        if scan and url.path == "/api/folder":
            path = parse_qs(url.query).get("path", [scan["root"]])[0]
            if known(path):
                view, cleaned, mine = analyze.folder_view(scan, rules, path), gone(), kept()
                view["items"] = [i | cleanable(i["path"], cleaned, mine) for i in view["items"]]
                return self.reply(200, view)
        if scan and url.path == "/api/changes":
            since = parse_qs(url.query).get("since", [""])[0]
            if since not in map(str, scan_ids()):
                return self.reply(404, {"error": "That scan is no longer saved."})
            try:
                return self.reply(200, changes(int(since)))
            except (OSError, ValueError, KeyError):
                return self.reply(500, {"error": "That scan couldn't be read. Choose another one."})
        if scan and url.path == "/api/goal":
            need = parse_qs(url.query).get("bytes", [""])[0]
            if not (need.isascii() and need.isdigit() and len(need) < 20 and 0 < int(need) <= scan["capacity"]):
                return self.reply(400, {"error": f"Enter an amount between 1 and {scan['capacity'] >> 30} GB."})
            cleaned, mine = gone(), kept()
            pool = [a | cleanable(a["path"], cleaned, mine) for a in scan["advice"]]
            return self.reply(200, clean.suggest([a for a in pool if not a["hidden"]], int(need)) | {"need": int(need)})
        if url.path == "/api/history":
            return self.reply(200, past())
        self.reply(404, {"error": "That folder isn't in the last scan."})

    def post(self):
        body = self.body()  # always read it all: Windows throws our answer away if we hang up on unread data
        if not self.allowed(True):
            return self.reply(403, {"error": "Not allowed"})
        if self.path == "/api/scan":
            if not WIZTREE:
                return self.reply(400, {"error": "Install WizTree first, then restart FreeStorage."})
            start_scan()
            return self.reply(200, overview())
        if self.path == "/api/compare" and scan:
            with lock:
                if not state["stage"]:
                    comparing.update(done=0, total=0, stop=False)
                    state.update(stage="comparing", started=time.time(), error=None)
                    threading.Thread(target=run_compare, daemon=True).start()
            return self.reply(200, overview())
        if self.path == "/api/compare-stop":
            comparing["stop"] = True
            return self.reply(200, overview())
        if self.path == "/api/open" and scan:
            path = body
            if known(path) and '"' not in path and os.path.exists(path + "\\" if path.endswith(":") else path):
                open_in_front(f'"{WINDOWS}\\explorer.exe" /select,"{path}"')  # Explorer needs this exact quoting
                return self.reply(200, {})
            return self.reply(404, {"error": "That item is no longer there. Scan again to refresh."})
        if self.path == "/api/open-bin":
            open_in_front([WINDOWS + r"\explorer.exe", "shell:RecycleBinFolder"])
            return self.reply(200, {})
        if self.path == "/api/settings" and body in WINDOWS_SETTINGS:
            open_in_front([WINDOWS + r"\explorer.exe", WINDOWS_SETTINGS[body]], "ApplicationFrameWindow")
            return self.reply(200, {})
        if self.path == "/api/config":
            try:
                new = json.loads(body)
            except (ValueError, RecursionError):
                new = None
            if not settings.valid(new):
                return self.reply(400, {"error": "That setting isn't available."})
            try:
                set_config(new)
            except OSError as e:
                return self.reply(500, {"error": f"Your settings couldn't be saved: {e.strerror}."})
            return self.reply(200, overview())
        if self.path in ("/api/keep", "/api/unkeep") and scan:
            paths = path_list(body)
            if not paths or self.path == "/api/keep" and not all(map(known, paths)):
                return self.reply(400, {"error": "That item isn't in the last scan."})
            keep(paths, self.path == "/api/keep")
            return self.reply(200, overview())
        if self.path == "/api/preview" and scan:
            paths = path_list(body)
            if paths is None:
                return self.reply(400, {"error": "That selection couldn't be read."})
            made_from, mine, choices = scan, kept(), config  # a scan that finishes while we check must not make this list look new
            result = clean.plan(made_from, analyze.Rules(HOME), paths, gone(), (saved_duplicates() or {"sets": []})["sets"], mine, choices)
            key = secrets.token_urlsafe(12)
            plans.clear()
            plans[key] = (made_from["scanned"], mine, choices, result["items"])
            return self.reply(200, result | {"id": key})
        if self.path == "/api/clean" and scan:
            # Only runs a list the person has just reviewed, exactly as shown, and only once.
            with lock:
                made, mine, choices, items = plans.pop(body, (None, None, None, None))
                if not items or made != scan["scanned"] or mine != kept() or choices != config:
                    return self.reply(409, {"error": "This list is out of date. Review your selection again."})
                if state["stage"]:
                    return self.reply(409, {"error": "Wait for the current scan or clean-up to finish."})
                global progress
                progress = {"total": len(items), "current": items[0]["path"], "results": [], "finished": False, "error": None}
                state.update(stage="cleaning", started=time.time(), error=None)
                threading.Thread(target=run_clean, args=(items, choices)).start()  # not a daemon: quitting waits for the current clean-up
            return self.reply(200, overview())
        self.reply(404, {"error": "Not found"})


def windows():
    """(handle, title, kind) of every visible window, front to back."""
    user32, found = ctypes.windll.user32, []

    @ctypes.WINFUNCTYPE(ctypes.c_bool, ctypes.c_void_p, ctypes.c_void_p)
    def look(hwnd, _):
        title, kind, window = ctypes.create_unicode_buffer(64), ctypes.create_unicode_buffer(64), ctypes.c_void_p(hwnd)
        if user32.IsWindowVisible(window):
            user32.GetWindowTextW(window, title, 64)
            user32.GetClassNameW(window, kind, 64)
            found.append((hwnd, title.value, kind.value))
        return True

    user32.EnumWindows(look, None)
    return found


def app_window():
    """The handle of our Edge window, or None."""
    return next((ctypes.c_void_p(h) for h, title, kind in windows() if title == "FreeStorage" and kind.startswith("Chrome_WidgetWin")), None)


def to_front(window):
    """Windows only lets the program in use give away the focus, but any program may lift a window above the others."""
    user32, window = ctypes.windll.user32, ctypes.c_void_p(window)
    if user32.IsIconic(window):
        user32.ShowWindow(window, 9)  # restore
    for above in (-1, -2):  # always on top, then normal again: it stays in front
        user32.SetWindowPos(window, ctypes.c_void_p(above), 0, 0, 0, 0, 0x1 | 0x2 | 0x40)  # keep size and place, show
    user32.SetForegroundWindow(window)


def open_in_front(command, kind="CabinetWClass"):
    """Start Explorer or Windows Settings, and lift the window it opens above ours."""
    before = {h for h, _, _ in windows()}
    subprocess.Popen(command)

    def lift():
        for _ in range(50):  # up to 5 seconds
            time.sleep(0.1)
            if new := next((h for h, _, k in windows() if k == kind and h not in before), None):
                return to_front(new)
        # Explorer can also open a tab in a window that was there. That one is in front of its others.
        if kind == "CabinetWClass" and (old := next((h for h, _, k in windows() if k == kind), None)):
            to_front(old)

    threading.Thread(target=lift, daemon=True).start()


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
            if missing >= 3:
                comparing["stop"] = True  # looking for duplicates changes nothing, so don't finish it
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
    TOKEN = saved_key()
    url = f"http://127.0.0.1:{port}/?key={TOKEN}"
    show = "--no-window" not in sys.argv
    try:
        server = Server(("127.0.0.1", port), Handler)
    except OSError:
        if not is_ours(port):
            say = f"FreeStorage can't start, because another program uses port {port} or Windows has reserved it. Restart your laptop and try again."
            message(say) if show else print(say)
        elif show:
            open_window(url)
        else:
            print(f"FreeStorage is already open at {url}")
        sys.exit()
    config = settings.load(CONFIG)
    first = HERE / "data" / "last-scan.json.gz"  # where the first version kept its only scan
    if first.is_file():
        SCANS.mkdir(parents=True, exist_ok=True)
        first.replace(scan_file(int(first.stat().st_mtime)))
    for when in scan_ids():
        try:
            scan = load_scan(when)
            break
        except (OSError, ValueError):
            print("A saved scan couldn't be read, so it was skipped.")
    if show and scan and WIZTREE and config["auto_scan"] and time.time() - scan["scanned"] > config["auto_scan"] * clean.DAY:
        start_scan()
    print(f"FreeStorage is running at {url}")
    if show:
        threading.Thread(target=quit_with_window, args=(server, url), daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
