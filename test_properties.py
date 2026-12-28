"""Run: python test_properties.py [name] [--seed N]

Each property is a rule that must hold for any input, tried on many random cases. They cover every bug and threat found so far.
A failure prints the seed that repeats it. Only throwaway files under data/ are touched, and the real Recycle Bin is never used.
"""
import csv
import ctypes
import gzip
import hashlib
import http.client
import json
import os
import random
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from urllib.parse import quote

os.environ.pop("NoDefaultCurrentDirectoryInExePath", None)  # clean.py must set it itself

import analyze as A
import app
import apps
import clean as C
import duplicates as D
import settings
from rules import CLEAN, COMMANDS, GROUPS

HERE = Path(__file__).resolve().parent
MB = 1 << 20
HOSTILE = ["a'b", "x & y", "a;b", "100%", "%PATH%", "^caret^", "\u2018q\u2019", "\u00e9\u4e2d", "a`b", "$(x)", "{a}", "x,y", "[z]", "a  b", "#h", "!x!"]
MARKUP = ["<img data-hacked>", '"><b data-hacked>', "' data-hacked='", '" data-hacked="', "&lt;img data-hacked&gt;", "${1}<svg data-hacked>"]


def put(path, data=b"x"):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path


def junction(link, target):
    subprocess.run(["cmd", "/c", "mklink", "/J", str(link), str(target)], check=True, capture_output=True)


def any_settings(r):
    return {k: r.choice(values) for k, (_, values) in settings.OPTIONS.items()}


def files_in(folder):
    """{relative path: contents}, never following links."""
    out = {}
    for d, dirs, names in os.walk(folder):
        dirs[:] = [n for n in dirs if not os.path.isjunction(os.path.join(d, n))]
        out |= {os.path.relpath(os.path.join(d, n), folder): Path(d, n).read_bytes() for n in names}
    return out


# ---------- what may be cleaned ----------

def only_the_persons_own_or_known_places(r, box):
    """Nothing outside the user folder, synced, hidden or belonging to Windows, an app or FreeStorage can ever be cleaned."""
    home = r"C:\Users\me"
    C.APP_DIR, C.synced_folders = home + r"\code\FreeStorage", lambda: [home.lower() + r"\team files", home.lower() + r"\work\uni\shared"]
    cloud = ["OneDrive", "OneDrive - Uni", "Dropbox", "Dropbox (Personal)", "iCloudDrive", "iCloud Photos", "Google Drive", "My Drive", "Nextcloud"]
    words = ["Windows", "System32", "Users", "me", "other", "AppData", "Local", "Roaming", "Temp", "Program Files", ".ssh", ".git", "Downloads", "Documents", "Desktop", "work", "uni", "shared",
             "Team files", "code", "FreeStorage", "data", "node_modules", "build", "Library", "x", "x.", "y ", "NUL", "$Recycle.Bin", "Cache", "uv", "caches", ".gradle", ".cache", "huggingface", "ms-playwright", "Android", "Sdk", "ndk", *cloud, *HOSTILE]
    emptied = tuple(p.replace("%LOCALAPPDATA%", home + r"\AppData\Local").lower() + "\\" for p, m in CLEAN.items() if m in ("old", "files"))
    whole = tuple(p.replace("%LOCALAPPDATA%", home + r"\AppData\Local").replace("%USERPROFILE%", home).lower() + "\\" for p, g in GROUPS.items() if g == "dev")
    known = {p.replace("%LOCALAPPDATA%", home + r"\AppData\Local").replace("%APPDATA%", home + r"\AppData\Roaming").replace("%USERPROFILE%", home).lower() for p in CLEAN}
    for _ in range(20_000):
        start = r.choice(["C:", home, home, home, home + r"\AppData\Local", home + r"\code\FreeStorage", "D:"])
        path = "\\".join([start, *r.choices(words, k=r.randint(0, 5))])
        path = r.choice([path, path.lower(), path.upper()])
        low, exists = path.lower(), r.random() < 0.7
        config = any_settings(r)
        method, reason = C.method_for(A.Rules(home, lambda p: exists), path, config)
        assert method or reason, path
        assert method or not C.method_for(A.Rules(home, lambda p: exists), path)[0], f"{path} can't be cleaned with {config}"
        assert not method or C.method_for(A.Rules(home, lambda p: exists), path, settings.DEFAULTS | {"dev": "bin"})[0], f"settings made {path} cleanable"
        if not method or low == r"c:\$recycle.bin":
            continue
        assert low.startswith(home.lower() + "\\"), path
        assert not low.startswith(whole), f"part of a package cache can go alone: {path}"
        own = (C.APP_DIR.lower() + "\\").startswith(low + "\\") or low.startswith(C.APP_DIR.lower() + "\\")
        assert not own, path
        parts = low[len(home) + 1:].split("\\")
        rebuilt = parts[-1] in {p[3:] for p in CLEAN if p.startswith("**")} and exists
        if C.group_of(A.Rules(home, lambda p: exists), path) == "own":
            assert method == {"bin": "recycle", "delete": "delete"}[config["own"]], path
        elif method != "recycle":
            assert low in known or low.startswith(emptied) or rebuilt or parts[0] == "appdata" and {"cache", "code cache", "gpucache"} & set(parts), path
        pick = re.fullmatch(r"\.cache\\[^\\]+|\.cache\\huggingface\\hub|\.gradle\\(wrapper(\\dists(\\[^\\]+)?)?|daemon)|appdata\\local\\(ms-playwright|android\\sdk(\\ndk)?)\\[^\\]+", low[len(home) + 1:])
        assert C.group_of(A.Rules(home, lambda p: exists), path) != "own" or parts[0] != "appdata" or pick, f"app data can go: {path}"
        if not rebuilt and low not in known and parts[0] != "appdata" and not pick:
            assert not any(p.startswith(".") for p in parts) and not {c.lower() for c in cloud} & set(parts), path
            assert parts != ["downloads"] and parts != ["documents"] and parts != ["desktop"], path
            assert not any((low + "\\").startswith(s + "\\") or s.startswith(low + "\\") for s in C.synced_folders()), path


def rename(old, new):
    """Windows can hold a file that was just written for a moment, so try again for up to 5 seconds."""
    for left in range(49, -1, -1):
        try:
            return os.rename(old, new)
        except PermissionError:
            if not left:
                raise
            time.sleep(0.1)


def nothing_is_lost(r, box):
    """Whatever changes between review and yes: other files survive, own files only ever move to the bin, and everything has a record."""
    C.APP_DIR = "Z:\\elsewhere"
    C.bin_limit, C.bin_size, C.synced_folders = lambda: 10 ** 9, lambda: 0, lambda: []
    seen = set()
    for case in range(25):
        home, outside, bin_ = box / f"h{case}", box / f"out{case}", box / f"bin{case}"
        far = box / f"far{case}"
        bin_.mkdir(parents=True)

        def recycle(path):
            shutil.move(path, bin_ / f"{len(os.listdir(bin_))}")
            return True
        C.recycle = recycle
        put(outside / "precious.txt", b"precious")
        sites = [home / "work" / f"site{i}" for i in range(3)]
        for s in sites:
            put(s / "package.json", b"{}"), put(s / "mine.txt", r.randbytes(9))
            if r.random() < 0.7:
                put(s / "package-lock.json", b"{}")
            for n in range(r.randint(1, 4)):
                put(s / "node_modules" / f"p{n}" / r.choice(HOSTILE) / "i.js", r.randbytes(9))
            if r.random() < 0.5:
                junction(s / "node_modules" / "linked", outside)
        flutter = home / "work" / "app"
        put(flutter / "pubspec.yaml"), put(flutter / "build", b"my own script")
        put(home / "Downloads" / r.choice(HOSTILE), b"download"), put(home / ".cache" / "tool" / "model.bin", r.randbytes(9)), put(home / ".cache" / "single.bin", r.randbytes(9))
        everything = [p for p in [*home.rglob("*")] if "linked" not in p.parts]
        children = {}
        for p in everything:
            children.setdefault(str(p.parent), []).append([p.name, 10, int(p.is_dir()), "2020/01/01"])
        scan, history = {"children": children}, C.History(box / f"history{case}")
        for _ in range(4):
            before = files_in(home)
            picked = {*r.sample(everything, min(len(everything), r.randint(0, 3))), *(s / "node_modules" for s in sites if r.random() < 0.6), *([flutter / "build"] if r.random() < 0.3 else [])}
            plan = C.plan(scan, A.Rules(str(home)), [str(p) for p in sorted(picked)], ())
            for s in sites:  # things that can happen while the list is on screen
                real = (s / "node_modules").is_dir() and not os.path.isjunction(s / "node_modules")
                match r.randint(0, 6):
                    case 0: (s / "package-lock.json").unlink(missing_ok=True)
                    case 1: (s / "package.json").unlink(missing_ok=True)
                    case 2 if real:
                        rename(s / "node_modules", s / f"moved{len(os.listdir(s))}"), junction(s / "node_modules", outside)
                    case 3 if real:
                        rename(s / "node_modules", s / f"moved{len(os.listdir(s))}"), put(s / "node_modules", b"a file now")
                    case 4 if s.is_dir() and not os.path.isjunction(s) and r.random() < 0.5:  # the whole project moved away, with a link left behind
                        far.mkdir(exist_ok=True)
                        os.rename(s, far / s.name), junction(s, far / s.name)
            before, away = files_in(home), files_in(far)
            may_vanish = [os.path.relpath(i["path"], home) for i in plan["items"] if i["method"] != "recycle"]
            lockless = {str(s / "node_modules") for s in sites if not (s / "package-lock.json").exists() or not (s / "package.json").exists()}
            held = open(r.choice([p for p in home.rglob("*") if p.is_file() and "linked" not in p.parts] or [outside / "precious.txt"]), "rb")
            progress = {"results": []}
            C.time.sleep, sleep = lambda s: None, time.sleep
            C.clean(plan["items"], str(home), history, progress)
            C.time.sleep = sleep
            held.close()
            assert files_in(outside) == {"precious.txt": b"precious"} and files_in(far) == away, "a link was followed"
            left, binned = files_in(home), {v for b in bin_.iterdir() for v in ([b.read_bytes()] if b.is_file() else files_in(b).values())}
            for path, data in before.items():
                if path not in left and data not in binned:
                    assert any(path.startswith(v + "\\") for v in may_vanish) and "node_modules" in path, f"lost {path}"
            for e in progress["results"]:
                seen.add((e["result"], os.path.basename(e["path"]) == "node_modules"))
                assert not (e["result"] == "deleted" and e["path"] in lockless), "deleted for good without a way to rebuild it"
            recorded = {e["id"]: e["result"] for e in history.read()}
            assert all(recorded[e["id"]] == e["result"] for e in progress["results"]), "no record"
    # FreeStorage never deletes projects under AppData, so a copy of it kept there would test nothing.
    assert {("deleted", True), ("recycled", True), ("recycled", False), ("failed", True)} <= seen, f"this didn't test enough: {seen}"


def settings_are_followed(r, box):
    """Whatever the settings: what should go to the bin is never lost, the rest never goes there, and new files and files in use stay."""
    C.APP_DIR = "Z:\\elsewhere"
    C.bin_limit, C.bin_size, C.synced_folders = lambda: 10 ** 12, lambda: 0, lambda: []
    C.time.sleep, seen = lambda s: None, set()
    for case in range(60):
        home, bin_, config, windows = box / f"h{case}", box / f"b{case}", any_settings(r), r.choice(["works", "works", "works", "refuses", "erases"])
        bin_.mkdir(parents=True)
        local = home / "AppData" / "Local"
        os.environ["LOCALAPPDATA"], os.environ["APPDATA"], os.environ["USERPROFILE"] = str(local), str(home / "AppData" / "Roaming"), str(home)
        places = {local / "Temp": "temp", local / "CrashDumps": "temp", local / "D3DSCache": "caches", local / "Google/Chrome/User Data/Default/Cache": "caches", home / ".gradle" / "caches": "dev",
                  home / "work" / "a" / "node_modules": "parts", home / "work" / "b" / "node_modules": "parts", home / "work" / "a" / "venv": "parts", home / "work" / "old": "own", home / "Downloads" / "film.mp4": "own"}
        put(home / "work" / "a" / "package.json"), put(home / "work" / "a" / "package-lock.json"), put(home / "work" / "b" / "package.json")
        put(home / "work" / "a" / "venv" / "pyvenv.cfg", r.randbytes(9)), put(home / "Downloads" / "film.mp4", r.randbytes(9))
        new = set()
        for p in places:
            for i in range(r.randint(1, 4)) if p.suffix != ".mp4" else ():
                f = put(p / r.choice(["", "deep\\er", "x & y"]) / f"{i}.bin", r.randbytes(9))
                if p.name == "Temp" and r.random() < 0.7:  # a file is as new as the later of its two dates, and the first can only be now
                    new.add(f)
        C_time, C.time.time = time.time, (lambda t=time.time() + 40 * C.DAY: t)  # everything is 40 days old, except what is touched now
        for f in new:
            age = r.uniform(0.1, 39)
            os.utime(f, (C.time.time() - age * C.DAY,) * 2)
            if age > config["temp_days"]:
                new = new - {f}
        everything = [p for p in home.rglob("*")]
        children = {}
        for p in everything:
            children.setdefault(str(p.parent), []).append([p.name, 9, int(p.is_dir()), "2020/01/01"])

        def recycle(path):
            if windows == "refuses":
                raise RuntimeError("Windows couldn't.")
            shutil.move(path, bin_ / f"{len(os.listdir(bin_))}")
            return windows != "erases"
        C.recycle = recycle
        picked = r.sample(list(places), r.randint(1, len(places)))
        plan = C.plan({"children": children, "projects": [{"path": str(home / "work" / "old")}]}, A.Rules(str(home)), [str(p) for p in picked], (), (), (), config)
        assert len(plan["items"]) == len(picked), plan["skipped"]
        before, progress, history = files_in(home), {"results": []}, C.History(box / f"history{case}")
        held = open(r.choice([p for p in everything if p.is_file()]), "rb")
        C.clean([dict(i) for i in plan["items"]], str(home), history, progress, config)
        C.time.time = C_time
        in_use = os.path.relpath(held.name, home)
        held.close()
        left, binned = files_in(home), {v for b in bin_.iterdir() for v in ([b.read_bytes()] if b.is_file() else files_in(b).values())}
        assert before[in_use] == left.get(in_use), "a file in use was removed"
        assert all(os.path.relpath(f, home) in left for f in new), "a new file was removed"
        assert (local / "Temp").is_dir() and (local / "D3DSCache").is_dir() and not list(home.rglob("*.freestorage-*")), "a folder is missing or was left behind"
        for i, e in zip(plan["items"], progress["results"]):
            place = Path(i["path"])
            group = places[place]
            mine = {k: v for k, v in before.items() if (home / k == place or place in (home / k).parents)}
            to_bin = config[group] == "bin" or config[group] == "auto" and (place.name == "venv" or place.parent.name == "b")
            assert group != "own" or place.name != "old" or i["warnings"], "no warning about work that exists nowhere else"
            assert (i["kind"] == "recycle") == to_bin and i["personal"] == (group == "own"), i
            seen.add((group, config[group], e["result"]))
            for k, v in mine.items():
                assert k not in left or left[k] == v
                assert not to_bin or k in left or v in binned, f"lost {k}"
                assert to_bin or v not in binned, f"{k} went to the bin"
            assert to_bin or e["result"] != "recycled"
            assert not (to_bin and windows != "works") or e["result"] in ("deleted", "failed", "kept"), e
            assert not (to_bin and windows == "refuses") or all(k in left for k in mine), "not put back"
            if e["result"] == "recycled" and e.get("bin"):
                assert e["bin"] != e["path"] and os.path.basename(e["bin"]) in e["note"]
        assert {e["id"]: e["size"] for e in history.read()} == {e["id"]: e["size"] for e in progress["results"]}
    want = {("temp", "bin", "recycled"), ("temp", "delete", "deleted"), ("caches", "bin", "recycled"), ("dev", "bin", "recycled"), ("dev", "delete", "deleted"), ("parts", "delete", "deleted"), ("own", "delete", "deleted"), ("own", "bin", "recycled")}
    assert want <= seen, f"this didn't test enough: {want - seen}"


def parts_of_temp_go_alone(r, box):
    """One item inside Temp or the cache of a browser or the graphics card can go by itself: everything beside it stays, and so do new files, files in use and links."""
    C.APP_DIR = "Z:\\elsewhere"
    C.bin_limit, C.bin_size, C.synced_folders = lambda: 10 ** 12, lambda: 0, lambda: []
    C.time.sleep, seen = lambda s: None, set()
    real_time = time.time
    outside = put(box / "outside" / "precious.txt", b"precious")
    for case in range(80):
        home, bin_, config, windows = box / f"h{case}", box / f"b{case}", any_settings(r), r.choice(["works", "works", "refuses", "erases"])
        bin_.mkdir(parents=True)
        temp, cache, web = home / "AppData" / "Local" / "Temp", home / "AppData" / "Local" / "D3DSCache", home / "AppData" / "Local" / "Google" / "Chrome" / "User Data" / "Default" / "Cache"
        names = r.sample([*HOSTILE, "claude", "Cache", "node_modules", "venv", "a.tmp", "a"], 6)
        tops, new = [], set()
        for root in (temp, cache, web):
            for n in names:
                files = [put(root / n, r.randbytes(9))] if r.random() < 0.4 else [put(root / n / r.choice(["", "deep\\er"]) / f"{i}.bin", r.randbytes(9)) for i in range(r.randint(1, 3))]
                tops.append(root / n)
                if (root / n).is_dir() and n not in HOSTILE and r.random() < 0.4:
                    junction(root / n / "linked", outside.parent)
                if root == temp:
                    new |= {f for f in files if r.random() < 0.3}
        now = real_time() + 40 * C.DAY
        for f in new:
            os.utime(f, (now - 3600,) * 2)
        children = {}
        for p in [temp, cache, web, *tops]:
            children.setdefault(str(p.parent), []).append([p.name, 9, int(p.is_dir()), "2020/01/01"])

        def recycle(path):
            if windows == "refuses":
                raise RuntimeError("Windows couldn't.")
            try:
                os.rename(path, bin_ / f"{len(os.listdir(bin_))}")
            except OSError:
                raise RuntimeError("In use.") from None
            return windows != "erases"
        C.recycle = recycle
        picked = r.sample(tops, r.randint(1, 5))
        plan = C.plan({"children": children}, A.Rules(str(home)), [str(p) for p in picked], (), (), (), config)
        assert len(plan["items"]) == len(picked) and not any(i["personal"] or i["title"] != Path(i["path"]).name for i in plan["items"]), plan
        lost = r.choice(picked) if r.random() < 0.2 else None  # it can vanish while the list is on screen
        if lost:
            shutil.rmtree(lost) if lost.is_dir() and not (lost / "linked").exists() else lost.unlink() if lost.is_file() else (lost := None)
        before = files_in(home)
        held = open(home / r.choice(sorted(before)), "rb") if before else None
        C.time.time = lambda: now
        progress = {"results": []}
        C.clean([dict(i) for i in plan["items"]], str(home), C.History(box / f"history{case}"), progress, config)
        C.time.time = real_time
        in_use = held and os.path.relpath(held.name, home)
        held and held.close()
        left, binned = files_in(home), {v for b in bin_.iterdir() for v in ([b.read_bytes()] if b.is_file() else files_in(b).values())}
        assert files_in(outside.parent) == {"precious.txt": b"precious"}, "a link was followed"
        assert temp.is_dir() and cache.is_dir() and web.is_dir() and not list(home.rglob("*.freestorage-*")), "a folder is missing or was left behind"
        results = {e["path"]: e for e in progress["results"]}
        assert not lost or results[str(lost)]["result"] == "failed"
        for k, v in before.items():
            f = home / k
            top = next(p for p in tops if p == f or p in f.parents)
            to_bin = config["temp" if temp in f.parents else "caches"] == "bin"
            busy = k == in_use or web in f.parents and in_use and top in (home / in_use, *(home / in_use).parents)  # a browser's folder goes whole or not at all
            stays = top not in picked or f in new or busy or to_bin and windows == "refuses"
            assert (left.get(k) == v) if stays else k not in left, (k, stays, results.get(str(top)))
            assert (v in binned) == (not stays and to_bin), f"{k} went to the wrong place"
            if not stays:
                seen.add((temp in f.parents, web in f.parents, to_bin, top == f))
        for p in picked:
            assert p.exists() or p == lost or not any(f == p or p in f.parents for f in new), "a new file's folder is gone"
    assert len(seen) == 12, f"this didn't test enough: {seen}"


def settings_are_always_valid(r, box):
    """No request or damaged file can set anything but the listed values, and a change cancels a list that was already reviewed."""
    port = serve(box)
    f = put(box / "home" / "a.txt")
    app.scan["children"] = {str(f.parent): [["a.txt", 5, 0, ""]]}
    app.run_clean = lambda *a: app.state.update(stage=None)
    odd = [None, 0, -1, 5, True, False, 1.0, "1", "", "bin", "delete", "BIN", [], {}, [1], 10 ** 30, "x" * 999]
    ok = lambda c: c.keys() == settings.DEFAULTS.keys() and all(any(v is a or v == a and type(v) is type(a) for a in settings.OPTIONS[k][1]) for k, v in c.items())
    changed = 0
    for _ in range(400):
        key = json.loads(call(port, "POST", "/api/preview", body=json.dumps([str(f)]).encode())[1])["id"]
        was = dict(app.config)
        body = r.choice([lambda: json.dumps({r.choice([*settings.OPTIONS, "other", ""]): r.choice(odd) for _ in range(r.randint(0, 2))}).encode(), lambda: json.dumps({k: r.choice(settings.OPTIONS[k][1]) for k in r.sample(list(settings.OPTIONS), 2)}).encode(),
                         lambda: json.dumps(r.choice(odd)).encode(), lambda: r.randbytes(20), lambda: b"[" * 9000])()
        code = call(port, "POST", "/api/config", body=body)[0]
        assert ok(app.config) and code in (200, 400) and (code == 200 or app.config == was), body
        assert app.config == was or settings.load(app.CONFIG) == app.config, "not saved"
        changed += app.config != was
        assert call(port, "POST", "/api/clean", body=key.encode())[0] == (200 if app.config == was else 409)
        while app.state["stage"]:
            time.sleep(0.001)
        if r.random() < 0.3:
            app.CONFIG.write_bytes(r.choice([b"", b"{", b"[1]", b"null", b"[" * 9000, r.randbytes(40), json.dumps({"own": "delete", "scans": r.choice(odd), "x": 1}).encode()]))
            assert ok(settings.load(app.CONFIG))
    assert changed > 50


def long_paths_never_reach_the_bin(r, box):
    """Windows erases folders holding paths of 260 characters or more, so anything longer than 247 must be refused."""
    for case in range(60):
        top = box / f"t{case}"
        lengths = []
        for _ in range(r.randint(1, 4)):
            want = r.randint(len(str(top)) + 3, 300) if r.random() < 0.5 else r.randint(245, 250)
            p = str(top)
            while want - len(p) > 1:
                n = min(want - len(p) - 1, r.randint(1, 60))
                p += "\\" + "d" * (n if want - len(p) - 1 - n != 1 else n + 1)
            os.makedirs(C.long(p), exist_ok=True)
            lengths.append(len(p))
        assert C.too_long_for_bin(str(top)) == (max(lengths) > 247), lengths


def in_the_bin_means_in_the_bin(r, box):
    """An item counts as recycled only if the bin's own index lists it, however full or odd the bin is."""
    C.time.sleep = lambda s: None
    for case in range(150):
        drive, now = str(box / f"d{case}") + "\\", time.time()
        paths = [rf"C:\Users\me\{r.choice(HOSTILE)}\{i}" for i in range(6)]
        inside = set()
        for i, p in enumerate(paths):
            kind = r.choice(["new", "v1", "old", "absent", "cut"])
            if kind == "absent":
                continue
            head, text = (1 if kind == "v1" else 2).to_bytes(8, "little") + bytes(16), (p + "\0").encode("utf-16-le")
            f = put(Path(drive, "$Recycle.Bin", f"S-1-{r.randint(1, 2)}", f"$I{i}"), (head + (b"" if kind == "v1" else len(p).to_bytes(4, "little")) + text)[:20 if kind == "cut" else None])
            if kind == "old":
                os.utime(f, (now - 900, now - 900))
            inside |= {p} if kind in ("new", "v1") else set()
        for p in paths:
            assert C.in_bin(p, now, drive) == (p in inside), p


def history_knows_where_things_are(r, box):
    """After any mix of recycling, restoring and emptying, History says for each item whether it is still in the bin."""
    for case in range(60):
        drive, folder, now, log, inside = str(box / f"d{case}") + "\\", box / f"u{case}", 1.7e9, [], {}
        bin_ = Path(drive, "$Recycle.Bin", "S-1-5")
        bin_.mkdir(parents=True), folder.mkdir()
        for n in range(r.randint(1, 14)):
            now += r.randint(20, 9000)
            f = folder / r.choice(["a.txt", "B.TXT", "c d"])
            match r.choice(["recycle", "recycle", "by hand", "restore", "empty one", "empty"]):
                case "recycle" | "by hand" as how:
                    put(f)
                    if how == "recycle":
                        log.append({"id": n, "path": str(f), "time": now, "result": "recycled"})
                        inside[n] = log[-1]
                    f.unlink()
                    size, when = bytes(8), int((now + r.random() * 9 + 11644473600) * 1e7).to_bytes(8, "little")
                    put(bin_ / f"$I{n}", (2).to_bytes(8, "little") + size + when + struct.pack("<I", len(str(f)) + 1) + (str(f) + "\0").encode("utf-16-le")), put(bin_ / f"$R{n}")
                case "restore" if inside:
                    n = r.choice(list(inside))
                    del inside[n]
                    (bin_ / f"$I{n}").unlink(), (bin_ / f"$R{n}").unlink(), put(folder / next(e["path"] for e in log if e["id"] == n))
                case "empty one" if inside:  # Windows can leave the index file behind
                    n = r.choice(list(inside))
                    del inside[n]
                    (bin_ / f"$R{n}").unlink()
                case "empty":
                    inside = {}
                    shutil.rmtree(bin_), bin_.mkdir()
        if r.random() < 0.3:
            put(bin_ / "$Ijunk", r.randbytes(r.randint(0, 60)))
        got = C.where_now(log + [{"id": "x", "path": "p", "time": 1, "result": "deleted"}], drive)
        # Something recycled by hand from the same place, after ours and before our next, can't be told apart from ours.
        for e in log:
            if e["id"] in inside:
                assert got[e["id"]] == "bin", (e, got)
            elif got[e["id"]] == "back":
                assert os.path.lexists(e["path"])
            elif got[e["id"]] == "bin":
                again = min((o["time"] for o in log if o["path"].lower() == e["path"].lower() and o["time"] > e["time"]), default=9e9)
                assert any(p == e["path"].lower() and e["time"] - 5 <= when < again and os.path.exists(where) for p, when, where in C.bin_records(drive))
            else:
                assert not os.path.lexists(e["path"])
        assert "x" not in got


def kept_things_are_left_alone(r, box):
    """What is on the Never suggest list, anything in it, and any folder that holds it is never offered or cleaned, until it is taken off."""
    C.APP_DIR, C.bin_limit, C.synced_folders = "Z:\\elsewhere", lambda: 10 ** 12, lambda: []
    apps.shortcuts = list
    port = serve(box)
    home = box / "home"
    folders = [home / "work" / f"s{i}" for i in range(4)] + [home / "work" / "s0" / "node_modules", home / "work" / "s1" / "node_modules", home / "games" / "Old Game"]
    for f in folders:
        put(f / "x.bin"), put(f / "package.json"), put(f / "package-lock.json")
    paths = [p for p in home.rglob("*")]
    children = {}
    for p in paths:
        children.setdefault(str(p.parent), []).append([p.name, 200 * MB, int(p.is_dir()), "2020/01/01"])
    text = {k: "t" for k in ("title", "what", "effect", "how")} | {"size": 200 * MB, "modified": "2020/01/01", "kept": 0}
    app.scan |= {"children": children, "sizes": {}, "biggest": [[str(p), MB, "2020/01/01"] for p in paths if p.is_file()], "projects": [{"path": str(f), "size": 200 * MB, "worked": "2020/01/01", "parts": [{"title": "n", "effect": "e", "path": str(f / "node_modules"), "size": MB}]} for f in folders[:4]],
                 "advice": [text | {"path": str(f), "verdict": "safe" if f.name == "node_modules" else "unknown", "category": "games" if f.parent.name == "games" else "dev"} for f in folders]}
    apps.installed = lambda: [("Game", str(folders[-1]), 5, None, True, None)]
    sent, seen = [], set()
    app.run_clean = sent.append
    low = lambda ps: [str(p).lower() for p in ps]
    touches = lambda p, ks: any(p == k or p.startswith(k + "\\") or k.startswith(p + "\\") for k in ks)
    kept = set()
    for _ in range(50):
        some = r.sample(paths, r.randint(1, 2))
        if r.random() < 0.6:
            assert call(port, "POST", "/api/keep", body=json.dumps([str(p) for p in some]).encode())[0] == 200
            kept |= set(low(some))
        else:
            assert call(port, "POST", "/api/unkeep", body=json.dumps([str(p).upper() for p in some]).encode())[0] == 200
            kept -= set(low(some))
        if r.random() < 0.15:
            kept.clear(), app.KEPT.write_bytes(r.choice([b"", b"{", b"5", b"[5, null]", r.randbytes(30), b"[" * 9000]))
        assert {p.lower() for p in app.kept_list()} == kept
        get = lambda p: json.loads(call(port, "GET", p)[1])
        shown = [i for i in get("/api/overview")["scan"]["advice"] if not i["hidden"]]
        offers = [i for i in shown if i["can"]] + [i for i in get("/api/apps")["items"] if i["can"]] + get("/api/goal?bytes=1000000000")["items"] + [i for i in get("/api/biggest")["items"] if i["can"]]
        for p in get("/api/projects")["items"]:
            offers += p["parts"] + [p] * p["can"]
        offers += [i for i in get("/api/folder?path=" + quote(str(home / "work")))["items"] if i["can"]]
        assert not [i for i in offers if touches(i["path"].lower(), kept)], kept
        seen |= {i["path"] for i in offers}
        for i in shown + get("/api/goal?bytes=1000000000")["ideas"] + get("/api/apps")["items"] + get("/api/projects")["items"]:
            assert not C.is_gone(i["path"], kept), "suggested, though it is kept"
        picks = r.sample(paths, 4)
        plan = C.plan(app.scan, A.Rules(str(home)), [str(p) for p in picks], (), (), kept)
        assert not [i for i in plan["items"] if touches(i["path"].lower(), kept)]
        if not kept:
            assert len(plan["items"]) + len(plan["skipped"]) and any(i["can"] for i in shown)
    assert len(seen) > 5 and not call(port, "POST", "/api/keep", body=b'["C:\\\\Windows"]')[0] == 200


def app_dates_are_never_too_old(r, box):
    """An app is never shown as opened longer ago than any record says, no space is counted twice, and odd records can't break the page."""
    def link(target, app_id=None, old=False):
        text = target.encode("mbcs", "replace") + b"\0"
        wide = target.encode("utf-16-le") + b"\0\0"
        info = struct.pack("<7I", 0, 28 if old else 36, 1, 0, 28 if old else 36, 0, 0) + (b"" if old else struct.pack("<2I", 36 + len(text), 0)) + text + (b"" if old else wide)
        ids = r.randbytes(r.randint(0, 40))
        return b"L\0\0\0" + bytes(16) + struct.pack("<I", 3) + bytes(52) + struct.pack("<H", len(ids)) + ids + info + (b"\x1f\0\0\0" + struct.pack("<I", len(app_id) + 1) + app_id.encode("utf-16-le") + b"\0\0" if app_id else b"")

    names = ["Zoom", "Dev & Co", "\u4e2d\u6587", "a'b", "Steam", "x"]
    for case in range(400):
        old = r.random() < 0.3
        target = rf"C:\Apps\{'plain' if old else r.choice(names)}\{r.randint(1, 9)}.exe"
        raw = link(target, old=old)
        assert apps.shortcut_target(raw) == target
        apps.shortcut_target(raw[:r.randrange(len(raw))]), apps.shortcut_target(r.randbytes(200)), apps.shortcut_target(b"L\0\0\0" + r.randbytes(200))
        apps.last_run(r.choice([None, 5, "x", r.randbytes(r.randint(0, 90))]))
    for case in range(400):
        folders = [rf"C:\Apps\{n}" for n in r.sample(names, 4)]
        folders += [folders[0] + r"\games\inner", r"C:\Program Files", "C:\\Windows\\x"]
        own = {f: r.randint(1, 900) * MB for f in folders}
        size = {f: own[f] + sum(own[g] for g in folders if g.startswith(f + "\\")) for f in folders}
        children = {}
        for f in folders:
            children.setdefault(f.rpartition("\\")[0], []).append([f.rpartition("\\")[2], size[f], 1, ""])
        ran, links, truth = {}, [], {f: [] for f in folders}
        for _ in range(r.randint(0, 9)):
            f, when = r.choice(folders), r.choice([0, r.randint(1, 10 ** 9)])
            exe = f"{f}\\{r.randint(1, 5)}.exe"
            match r.choice(["program", "shortcut", "id", "other"]):
                case "program": ran[exe.lower()] = when = max(when, ran.get(exe.lower(), 0))
                case "shortcut":
                    key = rf"c:\menu\{len(links)}.lnk"
                    links.append((key, exe.lower(), link(exe)))
                    ran[key] = when
                case "id":
                    name = f"Co.App{len(links)}"
                    links.append((rf"c:\menu\{len(links)}.lnk", exe.lower(), link(exe, name)))
                    ran[name.lower()] = when
                case "other": ran[r.choice(["ms.x!app", "co.app", "c:\\else\\y.exe", ""])] = 2 * 10 ** 9; continue
            for g in folders:
                if f == g or f.startswith(g + "\\"):
                    truth[g].append(when)
        steam = {f: r.choice([0, r.randint(1, 10 ** 9)]) for f in folders}
        found = [(r.choice(MARKUP), r.choice([f, f + "\\", f'"{f}"', f.upper()]), steam[f], None, r.random() < 0.5, "how") for f in folders] + [("n", r.choice(["", "\0", "C:", "C:\\", "\\\\evil\\x", "nope", "?" * 300]), 1, None, True, None)]
        got = {i["path"]: i for i in apps.listing({"children": children, "advice": []}, r"C:\Users\me", found, ran, links)["items"]}
        assert not set(got) & {r"C:\Program Files", "C:\\Windows\\x"}
        for f, i in got.items():
            told = truth[f] + [steam[g] for g in folders if g == f or g in got and g.startswith(f + "\\")]
            assert i["used"] == max(told), (f, i, told)
        assert sum(i["size"] for i in got.values()) <= sum(own.values())


# ---------- damaged files ----------

def history_survives_crashes(r, box):
    """After any crash or damage the history still opens, and every later clean-up is recorded in full."""
    for case in range(150):
        h, later = C.History(box / f"h{case}"), []
        for i in range(r.randint(1, 5)):
            h.write(id=str(i), path=f"p{i}", title="t", time=i, result="interrupted")
        raw = bytearray(h.file.read_bytes())
        match r.randint(0, 3):
            case 0: raw = raw[:r.randint(0, len(raw))]
            case 1: raw += r.choice([b"5\n", b"[]\n", b"null\n", b'{"id": []}\n', b'"x"\n', b'{"id": "z", "path": 5}\n'])
            case 2: raw += bytes(r.randint(1, 50))
            case 3: raw += r.randbytes(30)
        h.file.write_bytes(raw)
        for i in range(3):
            h.write(id=f"new{i}", path=f"q{i}", title="t", time=9, result="interrupted")
            h.write(id=f"new{i}", result="deleted")
            later.append(f"q{i}")
        got = [e["path"] for e in h.read() if e["result"] == "deleted"]
        assert got == later[::-1], (got, bytes(raw[-60:]))
        app.history, app.scan = h, {"scanned": 0}
        app.gone()
    lines = [{"id": str(i), "path": f"p{i}", "title": "t", "time": i, "result": "deleted", "freed": r.randint(0, 99)} for i in range(r.choice([3, 450]))]
    h.file.write_text("\n".join(map(json.dumps, lines)), "utf-8")
    past = app.past()  # the page lists the latest, but the total counts everything
    assert (past["total"], past["freed"]) == (len(lines), sum(l["freed"] for l in lines)) and [i["path"] for i in past["items"]] == [l["path"] for l in lines[::-1][:200]], past["total"]


def damaged_scans_are_skipped(r, box):
    """A damaged or incomplete saved scan is never fatal, and never taken for a good one."""
    app.SCANS = box
    whole = {k: 1 for k in ("root", "capacity", "free", "used", "unlisted", "files", "categories", "advice", "biggest", "sizes")} | {"scanned": 5, "children": {str(i): r.random() for i in range(3000)}}
    app.save_scan(whole)
    good, file = app.scan_file(5).read_bytes(), app.scan_file(5)
    assert app.load_scan(5) == whole
    for _ in range(400):
        raw = bytearray(good)
        match r.randint(0, 3):
            case 0: raw = raw[:r.randrange(len(raw))]
            case 1: raw[r.randrange(10, len(raw))] ^= 1 << r.randrange(8)
            case 2: raw = r.randbytes(200)
            case 3: raw = gzip.compress(json.dumps(r.choice([5, [], None, {}, {"scanned": 5}])).encode())
        file.write_bytes(raw)
        app.load_scan.cache_clear()
        try:
            assert app.load_scan(5) == whole
        except (OSError, ValueError):
            pass


def any_file_name_can_be_scanned(r, box):
    """No name, depth or damage in WizTree's list stops a scan, every byte is counted once, and last-day temp files aren't called cleanable."""
    home = r"C:\Users\me"
    for case in range(40):
        files, new = {}, time.strftime("%Y/%m/%d %H:%M:%S")
        fresh = set()
        for i in range(r.randint(1, 25)):
            depth = r.choice([1, 2, 3, 3, 1500]) if i == 0 else r.randint(1, 4)
            base = r.choice([home, home + r"\AppData\Local\Temp", home + r"\work", "C:", r"C:\Windows", home + r"\Downloads"])
            path = "\\".join([base, *(r.choice([*HOSTILE, *MARKUP, ".git", "node_modules", "build", "d"]).replace("\\", "") for _ in range(depth)), f"f{i}.bin"])
            files[path] = r.randint(1, 40) * MB
            if r.random() < 0.4:
                fresh.add(path)
        folders = {}
        for path, size in files.items():
            p = path
            while "\\" in p:
                p = p.rpartition("\\")[0]
                n = folders.get(p, (0, 0))
                folders[p] = (n[0] + size, n[1] + 1)
        used = folders["C:"][0]
        with open(box / "scan.csv", "w", encoding="utf-8-sig", newline="") as f:
            f.write("Generated\r\n")
            out = csv.writer(f)
            out.writerow("File Name,Size,Allocated,Modified,Attributes,Files,Folders,CREATEDDATE,DRIVECAPACITY,FREESPACE,USEDSPACE".split(","))
            out.writerows([p + "\\", s, s, "2020/01/01 00:00:00", 0, n, 0, "2020/01/01 00:00:00", *([used * 2, used, used] if p == "C:" else [])] for p, (s, n) in folders.items())
            out.writerows([p, s, s, new if p in fresh else "2020/01/01 00:00:00", 32, 0, 0, "2020/01/01 00:00:00"] for p, s in files.items())
        with open(box / "scan.csv", "ab") as f:
            f.write(b'"C:\\odd' + bytes(r.choice([[0xed, 0xa0, 0x80], [0xff], [0xc3], []])) + b'.txt",1,0,2020/01/01 00:00:00,32,0,0,2020/01/01 00:00:00\r\n')
        A.Rules.__init__.__defaults__ = (lambda p: True,)
        s = A.analyze(box / "scan.csv", home)
        assert sum(c["size"] for c in s["categories"]) + s["unlisted"] == s["used"] == used
        temp = home + r"\AppData\Local\Temp"
        old = sum(n for p, n in files.items() if p.startswith(temp + "\\") and p not in fresh)
        assert old == sum(a["size"] for a in s["advice"] if a["path"] == temp)


# ---------- other programs ----------

def git_never_runs_a_projects_programs(r, box):
    """Checking a downloaded project for unsaved work can't start anything it brought along, wherever it hides it."""
    C.APP_DIR = "Z:\\elsewhere"

    def git(repo, *args):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false", "-c", "protocol.file.allow=always", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()

    def new(path):
        put(path / "a.txt", b"aaaa"), git(path, "init", "-q"), git(path, "add", "."), git(path, "commit", "-qm", "1")
        return path

    def dirty_with_filter(path, name, setting, command):
        put(path / ".gitattributes", f"* filter={name}\n".encode()), git(path, "config", setting.format(name), command)
        put(path / "a.txt", b"bbbb")  # same size, so Git has to read it through the filter

    def signed_stash(repo, command):
        tree = git(repo, "rev-parse", "HEAD^{tree}")
        commit = put(repo.parent / f"{repo.name}.commit", f"tree {tree}\nauthor t <t@e.x> 1 +0000\ncommitter t <t@e.x> 1 +0000\ngpgsig -----BEGIN PGP SIGNATURE-----\n \n abcd\n -----END PGP SIGNATURE-----\n\ns\n".encode())
        git(repo, "update-ref", "--create-reflog", "-m", "s", "refs/stash", git(repo, "hash-object", "-t", "commit", "-w", str(commit)))
        script = put(repo.parent / f"{repo.name}.sh", f"#!/bin/sh\n{command}\n".encode())
        git(repo, "config", "gpg.program", script.as_posix()), git(repo, "config", "log.showSignature", "true")

    def attack(n):
        kind, x = ["filter", "process", "include", "submodule", "gpg", "lazy", "bare", "worktree", "fsmonitor", "hook", "plain", "plain worktree"][n % 12], random.Random(f"{r.random()}{n}")
        repo, mark = new(box / f"g{n}" / "repo"), box / f"g{n}" / "ran.txt"
        run, name = f'echo x > "{mark.as_posix()}"; cat', "".join(x.choices("abcXYZ", k=4))
        looked = repo
        match kind:
            case "filter": dirty_with_filter(repo, name, x.choice(["filter.{}.clean", "FILTER.{}.Clean"]), run)
            case "process": dirty_with_filter(repo, name, "filter.{}.process", run)
            case "include":
                dirty_with_filter(repo, name, "filter.{}.clean", run)
                text = (repo / ".git" / "config").read_text()
                cut = text.index("[filter")
                put(repo / "extra", text[cut:].encode()), put(repo / ".git" / "config", (text[:cut] + "[include]\n\tpath = ../extra\n").encode())
            case "submodule":
                inner = new(box / f"g{n}" / "inner")
                git(repo, "submodule", "add", "-q", inner.as_posix(), "sub"), git(repo, "commit", "-qm", "s")
                dirty_with_filter(repo / "sub", name, "filter.{}.clean", run)
                looked = x.choice([repo, repo / "sub"])
            case "gpg": signed_stash(repo, run.replace("; cat", ""))
            case "lazy":
                for k, v in (("extensions.partialClone", "origin"), ("remote.origin.url", "ext::sh -c " + run.replace("; cat", "").replace(" ", "% ")), ("remote.origin.promisor", "true"), ("protocol.ext.allow", "always"), ("core.repositoryformatversion", "1")):
                    git(repo, "config", k, v)
                tree = git(repo, "rev-parse", "HEAD^{tree}")
                o = repo / ".git" / "objects" / tree[:2] / tree[2:]
                os.chmod(o, 0o666), o.unlink()
            case "bare":  # a broken .git beside files that make the project itself look like a repository
                dirty_with_filter(repo, name, "filter.{}.clean", run)
                for f in ("HEAD", "config", "index", "objects", "refs"):
                    os.rename(repo / ".git" / f, repo / f)
                git(box, "config", "--file", str(repo / "config"), "core.bare", "false"), git(box, "config", "--file", str(repo / "config"), "core.worktree", repo.as_posix())
            case "worktree":
                side = box / f"g{n}" / "side"
                git(repo, "worktree", "add", "-q", str(side))
                dirty_with_filter(side, name, "filter.{}.clean", run)
                looked = side
            case "fsmonitor": git(repo, "config", "core.fsmonitor", run)
            case "hook": put(repo / ".git" / "hooks" / "post-index-change", f"#!/bin/sh\n{run}\n".encode()), git(repo, "update-index", "--force-remove", "a.txt")
            case "plain worktree":
                looked = box / f"g{n}" / "side"
                git(repo, "worktree", "add", "-q", str(looked)), put(looked / "new.txt")
            case "plain":
                git(repo, "config", "user.name", "me"), git(repo, "config", "core.hooksPath", ".husky"), put(repo / "new.txt")
        mark.unlink(missing_ok=True)
        said = C.only_here(str(looked))
        assert not mark.exists(), f"{kind} ran a program"
        assert said, f"{kind}: unsaved work went unmentioned"
        assert "plain" not in kind or "1 change was never committed." in said, said

    with ThreadPoolExecutor(6) as pool:
        list(pool.map(attack, range(36)))
    # Pointing elsewhere can leak your sign-in to another computer, even when nothing runs.
    for target in (r"\\evil\share\x", "//evil/share/x"):
        repo = box / f"unc{len(target)}{target[0] == '/'}"
        put(repo / ".git", f"gitdir: {target}".encode())
        assert not C.plain_repository(str(repo))
    for key in ("core.sshcommand", "core.pager", "core.worktree", "core.excludesfile", "include.path", "includeif.gitdir:x.path", "filter.x.clean", "diff.x.textconv", "lfs.extension.x.clean", "alias.status", "corexfilemode",
                "extensions.worktreeconfig", "credential.helper", "gpg.program", "submodule.x.update", "remote.x.uploadpack", "remote.x.vcs", "remote.x.y\ncore.pager", "log.showsignature"):
        assert not C.PLAIN_SETTINGS.fullmatch(key), key


def folder_names_are_never_commands(r, box):
    """No folder name can add to, or break out of, a command we run, and nothing runs from the current folder."""
    for argv, env in COMMANDS.values():
        assert not any("{path}" in a for a in argv) and "{path}" in env.values()
    fake = box / "bin"
    put(fake / "npm.cmd", b'@echo off\r\nif not "%*"=="cache clean --force" exit /b 3\r\n"' + sys.executable.encode() + b'" -c "import os,sys;open(os.environ[\'OUT\'],\'w\',encoding=\'utf-8\').write(os.environ[\'npm_config_cache\'])"\r\n')
    os.environ["PATH"], os.environ["OUT"] = f"{fake};{os.environ['PATH']}", str(box / "out")
    for _ in range(10):
        path = "C:\\Users\\" + "".join(r.choices("ab &^%!'();,=`\u2019", k=12)).strip() + "\\npm-cache"
        C.run_command("npm", path)
        assert (box / "out").read_text("utf-8") == path
    texts = ["".join(r.choices("ab ';$`\"&|(){}\u2018\u2019\u201a\u201b\u201c\u201d", k=r.randint(1, 25))) for _ in range(300)]
    script = put(box / "q.ps1", ("[IO.File]::WriteAllLines($args[0], [string[]]@(" + ",".join(app.ps_quote(t) for t in texts) + "))").encode("utf-8-sig"))
    ran = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(script), str(box / "said")], capture_output=True, text=True)
    assert not ran.returncode and not ran.stderr and (box / "said").read_text("utf-8").splitlines() == texts, ran.stderr[:300]
    here = box / "planted"
    for name in ("git.exe", "git.cmd", "npm.cmd", "msedge.exe"):
        put(here / name)
    os.chdir(here)
    found = [shutil.which(n) for n in ("git", "npm", "msedge")]
    os.chdir(HERE)
    assert not any(f and str(here).lower() in os.path.abspath(f).lower() or f and f.startswith(".") for f in found), found


# ---------- the local server ----------

def serve(box, **scan):
    home = box / "home"
    home.mkdir(exist_ok=True)
    C.APP_DIR = "Z:\\elsewhere"
    app.HOME, app.rules, app.history, app.SCANS, app.DUPLICATES, app.KEPT, app.CONFIG, app.config, app.WIZTREE = str(home), A.Rules(str(home)), C.History(box / "history"), box / "scans", box / "duplicates.json", box / "kept.json", box / "settings.json", settings.DEFAULTS, None
    app.scan = {"root": "C:", "capacity": 10 ** 9, "free": 5, "used": 5, "unlisted": 0, "files": 1, "categories": [], "advice": [], "biggest": [], "projects": [], "sizes": {}, "children": {"C:": []}, "scanned": time.time()} | scan
    server = app.Server(("127.0.0.1", 0), app.Handler)
    server.handle_error = lambda *a: None
    threading.Thread(target=server.serve_forever, daemon=True).start()
    return server.server_port


def call(port, method, path, headers=None, body=None):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        c.putrequest(method, path, skip_host=True)
        for k, v in ({"Host": f"127.0.0.1:{port}", "X-Token": app.TOKEN} | ({"Content-Length": str(len(body))} if body is not None else {}) | (headers or {})).items():
            if v is not None:
                c.putheader(k, v)
        c.endheaders(body)
        a = c.getresponse()
        return a.status, a.read(), a.headers
    finally:
        c.close()


def every_request_gets_a_safe_answer(r, box):
    """Any request is answered, and without the key and the right address nothing is told or done."""
    port = serve(box)
    app.subprocess.Popen = lambda *a, **k: (_ for _ in ()).throw(AssertionError("started a program"))
    apps.installed, apps.launches, apps.shortcuts = lambda: [], dict, list
    paths = ["/", "/who?x", "/api/overview", "/api/biggest", "/api/duplicates", "/api/projects", "/api/folder?path=C:", "/api/folder?path=C:%5C..%5CWindows", "/api/changes?since=x", "/api/changes?since=" + "9" * 5000,
             "/api/goal?bytes=" + "9" * 5000, "/api/goal?bytes=-1", "/api/goal?bytes=%C2%B2", "/api/history", "/nope", "/api/open", "/api/preview", "/api/clean", "/api/compare-stop", "/api/apps", "/api/settings", "/api/keep", "/api/unkeep", "/api/config", "//evil/x", "/%", "/?key=", "/?key=" + "a" * 43]
    bodies = [None, b"", b"[]", b"[5]", b"{", b'"x"', b"null", b"\xff\xfe", b'["C:\\\\Windows"]', b"C:\\Windows", b"[" * 5000, r.randbytes(50)]
    for i in range(500):
        method, path, body = r.choice(["GET", "POST"]), r.choice(paths), r.choice(bodies)
        bad = {}
        match r.randint(0, 4):
            case 0: bad = {"Host": r.choice(["evil.com", f"localhost:{port}", f"127.0.0.1:{port + 1}", f"127.0.0.1:{port}.evil.com", None])}
            case 1: bad = {"X-Token": r.choice([None, "", app.TOKEN[:-1], app.TOKEN.lower() + "x", "\xe9"])}
        odd = {"Content-Length": r.choice(["-1", "x", "1e3", "+5", "9" * 30, ""])} if method == "POST" and r.random() < 0.2 else {}
        status, data, headers = call(port, method, path, bad | odd, None if method == "GET" or odd else body)
        assert app.TOKEN.encode() not in data, f"{path} told the key"
        assert headers["X-Frame-Options"] == "DENY" and "'unsafe-inline'" not in headers["Content-Security-Policy"].split("script-src")[1].split(";")[0] and not headers["Access-Control-Allow-Origin"]
        if bad and not ("X-Token" in bad and path[:4] in ("/", "/who", "/?ke")):
            assert status == 403, (method, path, bad, status)
        assert status < 500, (method, path, body, data)
    status, page, headers = call(port, "GET", "/?key=" + app.TOKEN, {"X-Token": None})
    nonce = headers["Content-Security-Policy"].split("'nonce-")[1].split("'")[0].encode()
    assert status == 200 and app.TOKEN.encode() in page and page.count(b"<script") == page.count(b'<script nonce="' + nonce) == 1
    assert nonce not in call(port, "GET", "/?key=" + app.TOKEN)[1], "the script password must be new each time"
    del app.scan["biggest"]
    assert call(port, "GET", "/api/biggest")[0] == 500


def only_the_reviewed_list_runs_once(r, box):
    """State machine of a review: a list runs only if it is the latest, unused, made from the scan on screen, and nothing else is running."""
    port, ran = serve(box), []
    f = put(box / "home" / "f.bin")
    app.scan["children"][str(f.parent)] = [["f.bin", 1, 0, ""]]
    app.run_clean, C.bin_limit, C.synced_folders = lambda items, choices: ran.append(items), lambda: 10 ** 9, lambda: []
    real, ids, valid = C.plan, [], None
    for _ in range(250):
        match r.choice(["review", "review", "clean", "clean", "clean", "scan", "scan during review", "keep", "busy", "idle"]):
            case "keep":  # what the person decides to keep after a review must count
                assert call(port, "POST", "/api/keep", body=json.dumps([str(f)]).encode())[0] == 200
                if r.random() < 0.7:
                    call(port, "POST", "/api/unkeep", body=json.dumps([str(f)]).encode())
                    continue  # the same as before, so the review still counts
                assert not json.loads(call(port, "POST", "/api/preview", body=json.dumps([str(f)]).encode())[1])["items"]
                if valid and not app.state["stage"]:
                    app.plans[valid] = (app.scan["scanned"], set(), app.config, [{"title": "t", "path": "C:\\t"}])
                    assert call(port, "POST", "/api/clean", body=valid.encode())[0] == 409
                valid = None
                call(port, "POST", "/api/unkeep", body=json.dumps([str(f)]).encode())
            case "review":
                valid = json.loads(call(port, "POST", "/api/preview", body=json.dumps([str(f)]).encode())[1])["id"]
                ids.append(valid)
            case "scan during review":
                def slow(*a, **k):
                    out = real(*a, **k)
                    app.scan = app.scan | {"scanned": app.scan["scanned"] + 1}
                    return out
                C.plan = slow
                ids.append(json.loads(call(port, "POST", "/api/preview", body=json.dumps([str(f)]).encode())[1])["id"])
                C.plan, valid = real, None
            case "scan": app.scan, valid = app.scan | {"scanned": app.scan["scanned"] + 1}, None
            case "busy": app.state["stage"] = "reading"
            case "idle": app.state["stage"] = None
            case "clean":
                key, busy, before = r.choice(ids[-1:] * 4 + ids[-3:] + ["made up"]), app.state["stage"], len(ran)
                status = call(port, "POST", "/api/clean", body=key.encode())[0]
                time.sleep(0.005)
                should = key == valid and not busy
                assert (status == 200) == (len(ran) > before) == should, (key, valid, busy, status)
                if key == valid:
                    valid = None
                app.state["stage"] = busy


def only_freestorage_is_trusted(r, box):
    """Another program on our port is recognised, and never learns the key."""
    port, seen = serve(box), []
    assert app.is_ours(port)
    app.HERE = box
    if key := getattr(app, "saved_key", None):
        first = key()
        assert first == key() and len(first) >= 32
        who = subprocess.run(["icacls", str(box / "data" / "key")], capture_output=True, text=True).stdout.splitlines()
        assert os.environ["USERNAME"].lower() in who[0].lower() and not who[1].strip(), "others can read the key"

    class Squatter(app.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path + str(self.headers))
            answer = r.choice([b"", b"FreeStorage", self.path.encode(), hashlib.sha256(self.path.encode()).hexdigest().encode(), r.randbytes(64)])
            self.send_response(200), self.send_header("Content-Length", str(len(answer))), self.end_headers(), self.wfile.write(answer)

        def log_message(self, *a):
            pass
    other = app.ThreadingHTTPServer(("127.0.0.1", 0), Squatter)
    threading.Thread(target=other.serve_forever, daemon=True).start()
    assert not any(app.is_ours(other.server_port) for _ in range(20))
    assert seen and not any(app.TOKEN in s for s in seen)
    other.server_close()


# ---------- state machines ----------

def work_always_ends(r, box):
    """State machine of the app: whatever goes wrong, a stage ends, a second one can't start, and a finished scan is kept in memory."""
    port = serve(box)
    app.WIZTREE = "x"
    app.HERE = box
    for case in range(60):
        gate, fail, runs = threading.Event(), r.choice([None, None, OSError(28, "No space left on device"), ValueError("bad"), MemoryError()]), []

        def step(*a, **k):
            runs.append(1)
            gate.wait(5)
            if fail and kind != "save":
                raise fail
        kind = r.choice(["scan", "save", "compare", "clean"])
        old, fresh = app.scan, {"children": {}, "advice": [], "used": 1}

        def powershell(*a, **k):
            step()
            put(box / "data" / "scan" / "scan.csv")
            return subprocess.CompletedProcess(a, 0)
        app.subprocess = type("S", (), {"run": staticmethod(powershell), "TimeoutExpired": subprocess.TimeoutExpired, "CREATE_NO_WINDOW": 0})
        app.analyze.analyze = lambda *a: dict(old) | fresh
        app.json = type("J", (), {"dump": staticmethod(lambda *a: (_ for _ in ()).throw(OSError(28, "No space left on device")) if kind == "save" else json.dump(*a)), "dumps": json.dumps, "loads": json.loads, "load": json.load})
        app.duplicates.find, app.clean.clean = step, step
        app.plans["k"] = (app.scan["scanned"], set(), app.config, [{"title": "t", "path": "C:\\t"}])
        path = {"compare": "/api/compare", "clean": "/api/clean"}.get(kind, "/api/scan")
        assert call(port, "POST", path, body=b"k")[0] == 200
        for _ in range(3):
            call(port, "POST", r.choice(["/api/scan", "/api/compare", "/api/clean", "/api/compare-stop"]), body=b"k")
        assert app.state["stage"], "it should be busy"
        gate.set()
        end = time.time() + 5
        while app.state["stage"] and time.time() < end:
            time.sleep(0.002)
        assert not app.state["stage"], f"stuck after {kind} with {fail!r}"
        assert len(runs) == 1, "two things ran at once"
        if kind == "save" or kind == "scan" and not fail:
            assert app.scan is not old, "a finished scan was thrown away"
        assert not list((box / "scans").glob("*.part")), "half a file was left behind"
        assert kind != "save" or "couldn't be saved" in app.state["error"]
        call(port, "GET", "/api/overview")


def closing_waits_and_stop_stays_stopped(r, box):
    """State machine of the window: only a window that is really gone ends the app, never during work, and Stop is not undone."""
    for case in range(400):
        ticks, log = 0, []
        busy_until, stop_at = r.randint(0, 25), r.choice([None, r.randint(0, 15)])
        there = [r.random() < 0.8 for _ in range(r.randint(0, 25))]  # a page that reloads loses its title for a moment
        app.state["stage"], app.comparing["stop"], stopped = "comparing" if busy_until else None, False, False

        def window():
            return there[ticks] if ticks < len(there) else False

        def sleep(_):
            nonlocal ticks, stopped
            log.append(window())
            assert not stopped or app.comparing["stop"], "Stop was undone"
            ticks += 1
            if ticks == stop_at:
                app.comparing["stop"] = stopped = True
            if ticks >= busy_until:
                app.state["stage"] = None
            assert ticks < 200, "never ended"
        app.app_window, app.open_window, app.time = window, lambda url: True, type("T", (), {"sleep": staticmethod(sleep)})
        ended = []
        app.quit_with_window(type("S", (), {"shutdown": lambda self: ended.append(ticks)})(), "")
        assert ended and log[-3:] == [False] * 3 and not app.state["stage"], (log, busy_until)


# ---------- choosing ----------

def goals_are_short_and_safe(r, box):
    """A goal list reaches the goal if it can, holds nothing it doesn't need, counts nothing twice and never includes own files."""
    for _ in range(3000):
        pool = []
        for i in range(r.randint(0, 9)):
            method = r.choice(["folder", "old", "recycle", None])
            path = (r.choice(pool)["path"] if pool and r.random() < 0.3 else "C:") + f"\\{i}"
            pool.append({"path": path, "size": r.randint(1, 50), "verdict": r.choice(["safe", "review", "unknown", "keep"]), "method": method, "personal": method == "recycle" and r.random() < 0.3, "chosen": r.random() < 0.3, "can": bool(method), "gone": r.random() < 0.1, "modified": r.choice(["2020/01/01", "2999/01/01"])})
        need = r.randint(1, 120)
        g = C.suggest(pool, need)
        items = g["items"]
        assert g["total"] == sum(i["size"] for i in items) and g["short"] == max(0, need - g["total"])
        assert not any(i["personal"] or i["method"] is None or i["method"] == "recycle" and not i["chosen"] or i["gone"] for i in items)
        assert not any(a is not b and a["path"].startswith(b["path"] + "\\") for a in items for b in items), "counted twice"
        assert g["short"] or all(g["total"] - i["size"] < need for i in items), "holds something it doesn't need"


def duplicates_are_exact(r, box):
    """Copies are grouped by contents alone, a set-aside copy is never preferred, and losing the last copy always gives a warning."""
    C.APP_DIR = "Z:\\elsewhere"
    C.bin_limit, C.bin_size, C.synced_folders = lambda: 10 ** 9, lambda: 0, lambda: []
    for case in range(25):
        home = box / f"h{case}"
        contents = [r.randbytes(r.choice([5, 300_000])) for _ in range(3)]
        twin = bytearray(contents[0])
        twin[r.randrange(len(twin))] ^= 1  # one bit apart
        contents.append(bytes(twin))
        files = [put(home / r.choice(["Documents", "Downloads", "Work", "Work\\_arsip_x", "Backup"]) / f"{i}{r.choice(['', ' (1)', ' - Copy'])}.bin", r.choice(contents)) for i in range(r.randint(2, 9))]
        found = D.find([str(f) for f in files], {"done": 0, "total": 0, "stop": False})["sets"]
        groups = {}
        for f in files:
            groups.setdefault(f.read_bytes(), set()).add(str(f))
        assert sorted(sorted(c["path"] for c in s) for s in found) == sorted(sorted(g) for g in groups.values() if len(g) > 1)
        aside = lambda p: any(w in p.lower() for w in ("downloads", "arsip", "backup"))
        for s in found:
            plain = [c["path"] for c in s if not D.COPY_NAME.search(c["path"])]
            assert not plain or s[0]["path"] in plain and (not aside(s[0]["path"]) or all(map(aside, plain)))
        children = {}
        for f in files:
            children.setdefault(str(f.parent), []).append([f.name, 10, 0, ""])
        edited = {str(f) for f in files if r.random() < 0.2}
        for p in edited:
            Path(p).write_bytes(b"edited later")
        picked = {str(f) for f in files if r.random() < 0.6}
        for i in C.plan({"children": children}, A.Rules(str(home)), list(picked), (), found)["items"]:
            s = next((s for s in found if any(c["path"] == i["path"] for c in s)), None)
            survivors = s and [c for c in s if c["path"] not in picked and c["path"] not in edited]
            assert not s or bool(i["warnings"]) == (not survivors or i["path"] in edited), (i, survivors)


# ---------- the page ----------

HARNESS = r"""
const wait = ms => new Promise(r => setTimeout(r, ms)), real = window.fetch, wrong = [];
let slow = 0, change = null;
window.requestAnimationFrame = f => setTimeout(() => f(performance.now()), 16);  // waiting for a real frame lets this browser's simulated clock run out
window.fetch = async (...a) => { await wait(Math.random() * slow); const out = a[0] === "/api/overview" && change?.(); if (out === "fail") throw Error("cut off"); const x = await real(...a); if (!out) return x; const j = await x.json(); return new Response(JSON.stringify({ ...j, ...out })); };
const check = (ok, what) => { if (!ok) wrong.push(what); };
addEventListener("unhandledrejection", e => check(false, "error: " + e.reason));
addEventListener("load", async () => { try {
  await wait(500);
  const heads = {}, pages = ["#overview", "#grew", "#clean", "#projects", "#apps", "#duplicates", "#explore", "#files", "#history"];
  for (const p of pages) {
    location.hash = p; await wait(400);
    for (const v of p === "#clean" ? document.querySelectorAll("[data-verdict]").length ? [...Object.keys(VERDICTS), "hidden"] : [] : [null]) {
      if (v) { view.verdict = v; await render(true); }
      document.querySelectorAll("details").forEach(d => d.open = true);
      check(app.innerText.includes("data-hacked") || p === "#overview" || p === "#grew" || v, "test: no hostile name on " + p);
      check(!document.querySelector("[data-hacked], img, main svg:not(.i)"), "a name became part of the page on " + p);
      if (p === "#overview") { view.cat = data.scan.categories[0].id; await render(true); }
      if (p === "#overview") check([...app.querySelectorAll(".where .row")].every(e => e.querySelector("small")?.textContent === "of " + size(5 * 2 ** 20)), "Overview hides that a folder holds more");
      const real = p === "#apps" ? [] : [...app.querySelectorAll(".name + .path[data-tip]")].filter(e => e.dataset.tip.includes("\\"));  // apps go by the name Windows gives them
      check(real.every(e => e.previousElementSibling.textContent === base(e.dataset.tip)), "not the real name on " + p + " " + v);
      if (p === "#clean" && v !== "hidden") check([...app.querySelectorAll(".pick .name")].map(e => e.textContent).join() === groups(v).map(g => names(g.items)).join(), "not the real names in " + v);
      check(names([{ path: "C:\\A\\DXCache" }, { path: "C:\\B\\DxCache" }, { path: "C:\\Temp" }]) === "DXCache, Temp", "a group should use the largest one's spelling");
    }
    heads[p] = app.querySelector("h1").textContent;
  }
  for (const f of data.scan.advice.slice(0, 5)) picked.set(f.path, f.size);
  picked.set(HOSTILE_FILE, 5); await review();
  check(dlg.innerText.includes("data-hacked"), "test: no hostile name in the review"); check(!dlg.querySelector("[data-hacked], img"), "a name became part of the review"); dlg.close();
  location.hash = "#clean"; await wait(400); view.verdict = "review"; await render(true);
  const first = $("[data-keep]"), wanted = JSON.parse(first.dataset.keep), count = data.scan.kept.length; first.click(); await wait(800);
  check(data.scan.kept.length === count + wanted.length, "Never suggest did nothing"); check(!groups("review").some(g => g.items.some(a => wanted.includes(a.path))), "a kept item is still suggested");
  view.verdict = "hidden"; await render(true); for (let i = 0; i < 40 && $("[data-unkeep]"); i++) { $("[data-unkeep]").click(); await wait(300); }
  check(!data.scan.kept.length && view.verdict === "safe", "Suggest again did nothing");
  check(/^Scanned .+/.test($("#rescan").textContent) && $("#rescan").dataset.tip === "Scan again", "the scan button doesn't say when the last scan was");
  for (const p of [HOSTILE_FILE.slice(0, HOSTILE_FILE.lastIndexOf("\\")), "C:"]) {
    location.hash = "#explore"; await wait(300); await explore(p); await wait(200);
    const shown = [...document.querySelectorAll(".item:not(.head) .name")].map(n => n.textContent.trim()), names = (await folder(p)).items.map(i => i.name.trim());
    check(shown.length && shown.sort().join() === names.sort().join(), "Explore shows the wrong names in " + p + ": " + shown);
  }
  { const row = why => { const d = document.createElement("div"); d.innerHTML = box({ path: "C:\\x", size: 1, can: !why, why, verdict: "safe" }); return d.firstElementChild; };
    check(row().querySelector("input") && row("Because <b data-hacked>").dataset.tip === "Because <b data-hacked>" && !row("x").querySelector("input"), "a locked row doesn't say why"); }
  for (const p of ["#explore", "#files"]) {
    location.hash = p; await wait(400); const spot = $(".item [data-keep]"), paths = spot.dataset.keep, [path] = JSON.parse(paths); picked.set(path, 5);
    spot.click(); await wait(600); const undo = [...document.querySelectorAll(".item [data-unkeep]")].find(b => b.dataset.unkeep === paths);
    check(undo && undo === document.activeElement && undo.closest(".item").innerText.includes("Never suggest") && !undo.closest(".item").querySelector("[data-pick]") && !picked.has(path), "Never suggest this does nothing on " + p);
    if (p === "#explore") { await explore(path); check(!document.querySelector(".item [data-keep], .item [data-unkeep]"), "a folder inside a kept one offers a button that does nothing"); await render(true); }
    [...document.querySelectorAll(".item [data-unkeep]")].find(b => b.dataset.unkeep === paths)?.click(); await wait(600); check(!data.scan.kept.length && $(".item [data-keep]"), "it can't be undone on " + p);
  }
  $("#keys").click(); check(dlg.open && dlg.innerText.includes("Shortcuts"), "the shortcuts button does nothing"); check(dlg.closedBy === "any", "a click outside doesn't close Shortcuts");
  toast("over the window"); check($("#toast").matches(":popover-open"), "a message hides behind an open window"); dlg.close();
  await review(); check(dlg.closedBy === "any", "a click outside doesn't close the review"); dlg.close();
  data.cleaning = { finished: false, results: [], total: 1, current: "x" }; cleaning(); check(dlg.closedBy === "none", "the progress can be closed while cleaning"); data.cleaning = { ...data.cleaning, finished: true }; cleaning(); check(dlg.closedBy === "any", "a click outside doesn't close the result"); dlg.close(); data.cleaning = null;
  picked.clear(); location.hash = "#clean"; await wait(500);
  check(!$("[data-goal-clear]"), "Clear shows without a goal"); await findGoal(1e-6); $("[data-goal]")?.click(); await wait(500); dlg.close();
  const paths = [...document.querySelectorAll(".goal .list [data-go]")].map(b => b.dataset.go); check(view.goal.items.every(i => paths.includes(i.path)), "a suggested item can't be opened");
  check([...document.querySelectorAll(".goal .list > *")].every(e => e.matches("button.row, details")), "part of a suggested row can't be clicked");
  $("[data-goal-clear]").click(); check(!view.goal && !$("#gb").value && !$(".goal h3") && !$("[data-goal-clear]") && !picked.size && document.activeElement.id === "gb", "Clear doesn't reset the goal");
  picked.clear(); location.hash = "#projects"; await wait(500);
  {
    const row = $(".pick details").parentElement, box = s => row.querySelector(s), [left, part, whole] = ["[data-row=parts]", ".parts [data-pick]", "[data-row=whole]"], bar = () => $("#bar span")?.textContent.split(",")[0];
    check(!box("details").open && $("[data-expand]").textContent === "Expand all", "rows should start closed");
    $("[data-expand]").click(); await wait(200); check([...document.querySelectorAll("details")].every(d => d.open) && $("[data-expand]").textContent === "Collapse all", "Expand all did nothing");
    box(part).click(); check(box(left).checked && bar() === "1 folder in 1 project", "ticking a project's folder: " + bar());
    box(whole).click(); check(box(part).checked && box(part).disabled && box(left).checked && box(left).disabled && bar() === "1 whole project", "ticking a whole project: " + bar());
    box(whole).click(); check(!box(part).disabled && bar() === "1 folder in 1 project", "unticking a whole project: " + bar());
    await render(true); check(document.querySelectorAll("details[open]").length > 1, "redrawing a page closes its rows");
    $("[data-expand]").click(); await wait(200); check(!document.querySelector("details[open]"), "Collapse all did nothing"); picked.clear(); sync();
    $("[data-all]").click(); check(!document.querySelector("[data-row=whole]:checked") && picked.size === $("[data-all]").closest(".panel").querySelectorAll("[data-row=parts]").length, "Select all takes the person's own files"); picked.clear(); sync();
  }
  for (const p of ["#explore", "#files", "#clean", "#history"]) { location.hash = p; await wait(300); data.error = "It failed"; await render(true); check(app.querySelector(".error")?.textContent === "It failed", "a failed scan is silent on " + p); data.error = null; }
  location.hash = "#files"; await wait(400);
  check([...document.querySelectorAll(".item:not(.head) .name")].every(n => n.firstChild.textContent.trim() === base(n.querySelector(".path").dataset.tip).trim()), "Largest files shows a wrong name");
  location.hash = "#settings"; await wait(400);
  const choose = async (id, v) => { const s = $("#set-" + id); s.value = v; s.dispatchEvent(new Event("change", { bubbles: true })); await wait(500); };
  check(!app.innerText.includes("undefined") && Object.keys(data.options).every(k => $("#set-" + k)?.options.length === data.options[k].values.length && $("#set-" + k).selectedIndex >= 0), "a setting is missing or has no name");
  await choose("all", "bin"); check(HOW.every(k => data.config[k] === "bin") && $("#set-all").value === "bin", "Everything didn't set the five");
  await choose("temp", "delete"); check($("#set-all").value === "", "Everything should say Mixed");
  await choose("own", "delete"); check(dlg.open && data.config.own === "bin", "own files changed without asking"); dlg.close(); await wait(300); check($("#set-own").value === "bin", "Cancel isn't shown: " + JSON.stringify([$("#set-own").value, data.config.own, location.hash, dlg.open, document.hidden]));
  await choose("own", "delete"); $("[data-config]").click(); await wait(600); check(data.config.own === "delete" && !dlg.open, "couldn't choose to delete own files");
  await choose("theme", "dark"); check(getComputedStyle(document.body).backgroundColor === "rgb(18, 23, 29)", "the theme didn't change");
  $("[data-reset]").click(); await wait(600); check(Object.keys(data.options).every(k => data.config[k] === data.options[k].default), "Reset did nothing");
  for (const [way, length] of [["day", 10], ["month", 7]]) {
    await choose("dates", way); location.hash = "#files"; await wait(400);
    const shown = [...document.querySelectorAll(".item:not(.head) .opt.num")].map(e => e.textContent), wanted = sorted((await api("biggest")).items).map(i => i.modified.slice(0, length).replaceAll("/", "-"));
    check(shown.length && shown.join("|") === wanted.join("|"), "Changed doesn't follow the setting " + way); check(changedOn({ modified: "2026/12/28" }) === "2026-12-28".slice(0, length), "a wrong date for " + way);
    location.hash = "#settings"; await wait(400);
  }
  const old = data;
  check(JSON.stringify([rest([0, 40], [30, 40]), rest([29, 40], [30, 40]), rest([75, 20], [30, 40]), rest([50, 40], [30, 40])]) === "[[30,10],[30,40],null,[50,20]]", "Stack cuts blocks wrong");
  localStorage.clear(); data = { ...old, stage: "reading", elapsed: 5 }; await render();
  {
    const room = $("#arcade"), space = () => document.dispatchEvent(new KeyboardEvent("keydown", { key: " ", bubbles: true })), blocks = () => room.querySelectorAll("i").length, says = () => room.querySelector(".msg")?.textContent || "", score = () => parseInt($("#score").textContent.slice(6));
    const area = room.getBoundingClientRect(), main = app.getBoundingClientRect(); check(area.width >= main.width - 57 && innerHeight - area.bottom < 30 && area.height > innerHeight / 2, "the game doesn't fill the page: " + JSON.stringify(area));
    const start = async id => { $(`[data-game=${id}]`).click(); check(says().includes("to start") && document.activeElement === room && $(`[data-game=${id}]`).ariaPressed === "true", id + " isn't ready"); room.play.press(); check(!says(), id + " doesn't start"); return room.play; };
    check(blocks() === 0 && says().startsWith("Stack"), "a game starts by itself"); space(); check(blocks() === 2, "Space doesn't start Stack"); space(); check(blocks() === 3 && score() === 1, "a block that fits isn't kept");
    data = { ...data, stage: "sorting" }; await render(); check($("#arcade") === room && blocks() === 3 && app.querySelector("h1").textContent === "Sorting your files", "sorting interrupts the game");
    space(); check(says().includes("missed") && score() === 1, "a miss doesn't end the game"); space(); check(says().includes("missed"), "a late press starts over at once");
    let play = await start("snake"); play.act("key", "left", true); play.act("tick", 50); check(!says(), "turning back ends Snake"); for (let i = 0; i < 400; i++) play.act("tick", 50); check(says().includes("hit the wall"), "Snake goes through the wall");
    play = await start("snake"); for (const k of ["down", "left", "up"]) play.act("key", k, true); for (let i = 0; i < 12; i++) play.act("tick", 50); check(!says(), "a short snake can hit itself");
    play = await start("bricks"); for (let i = 0; i < 30000 && score() < 70 && !says(); i++) { const ball = room.children[2], x = (parseFloat(ball.style.left) + 9) / room.clientWidth; play.act("press"); play.act("point", x + (i % 13 - 6) / 95); play.act("tick", 16); }
    check(!says() && score() >= 70, "Bricks can't be cleared: " + score() + says()); for (let i = 0; i < 9000 && !says(); i++) { play.act("press"); play.act("point", i % 400 < 200 ? 0 : 1); play.act("tick", 16); } check(says().includes("out of balls"), "Bricks never ends");
    play = await start("bricks"); play.act("key", "right", true); play.act("tick", 50); const moved = room.children[1].style.left; play.pause(true); play.act("tick", 50); check(parseFloat(moved) > 43 && room.children[1].style.left === moved, "a held key sticks after leaving the window");
    for (let i = 0; i < 40; i++) { play = await start("mines"); play.act("press", Math.random(), Math.random()); check(says() === "" || says().includes("every mine"), "the first click can be a mine"); }
    play.act("flag", 0, 0); const flagged = room.children[0].textContent; play.act("press", 0, 0); check(!flagged || !says(), "a flagged mine opens"); if (flagged) play.act("flag", 0, 0);
    for (let y = 0; y < 60 && !says(); y++) for (let x = 0; x < 90 && !says(); x++) play.act("press", x / 90, y / 60); check(says().includes("mine") && score() > 0, "Mines never ends");
    { const broke = []; const on = e => broke.push(e.message); addEventListener("error", on);
      for (const id in GAMES) { await start(id); for (let i = 0; i < 3; i++) await new Promise(requestAnimationFrame); } removeEventListener("error", on); check(!broke.length, "a game crashes while it runs: " + broke[0]); }
    arcade("stack"); check(+localStorage.bricks >= 70 && $("#score").textContent === "Score 0. Best 1.", "best scores aren't kept"); localStorage.clear();
  }
  data = old; await render(); check(!$("#arcade"), "the game stays after the scan");
  slow = 300;
  for (let round = 0; round < 25; round++) {
    cache = {}; let last;
    for (let i = 0; i < 4; i++) { last = pages[Math.floor(Math.random() * pages.length)]; location.hash = last; await wait(Math.random() * 150); }
    await wait(1500);
    check(app.querySelector("h1").textContent === heads[last], `${last} shows "${app.querySelector("h1").textContent}"`);
  }
  const done = { finished: true, total: 1, current: "", results: [], error: null }, busy = { ...done, finished: false };
  for (const [end, name] of [[{ stage: null, cleaning: done }, "finished"], [{ stage: null, cleaning: null }, "restarted"]]) {
    let n = 0; slow = 0;
    change = () => ++n < 3 ? { stage: "cleaning", cleaning: busy } : n < 6 ? "fail" : end;
    data.stage = null; await refresh(); await wait(9000);
    check(!data.stage && !poll, name + ": still waiting"); check(!dlg.open || dlg.querySelector("[data-close]"), name + ": a dialog that can't be closed"); if (dlg.open) dlg.close(); change = null; await refresh();
  }
} catch (e) { wrong.push("crashed: " + e.stack); }
  document.documentElement.innerHTML = "<body>RESULT" + btoa(unescape(encodeURIComponent(JSON.stringify([...new Set(wrong)])))) + "END</body>"; });
"""

LAYOUT = r"""
{  // its own block, so its names can't clash with the page's
const wait = ms => new Promise(r => setTimeout(r, ms)), wrong = [];
const rect = e => e.getBoundingClientRect(), label = e => `${e.tagName.toLowerCase()} "${e.textContent.trim().slice(0, 30)}"`;
function look(where) {
  const root = dlg.open ? dlg : document.body, seen = e => e.checkVisibility({ visibilityProperty: true }) && !e.closest("#bar, #toast, #tip") && (dlg.open || !e.closest("dialog")), say = t => wrong.push(`${innerWidth} wide, ${where}: ${t}`);
  if (document.documentElement.scrollWidth > innerWidth) say("the page scrolls sideways");
  if (dlg.open && dlg.scrollWidth > dlg.clientWidth) say("the dialog is too narrow for its text");
  const menu = $("nav"); if (menu.scrollWidth > menu.clientWidth || innerHeight > 520 && menu.scrollHeight > menu.clientHeight) say("the menu doesn't fit");
  if (!$("#rescan").hidden && $("#when").offsetWidth && rect($("#when")).right > rect($("#rescan")).right - 8) say("the scan button is too narrow");
  const parts = [], walk = document.createTreeWalker(root, NodeFilter.SHOW_TEXT);
  const add = (e, q) => { let l = q.left, t = q.top, r = q.right, b = q.bottom; for (let p = e; p !== document.documentElement; p = p.parentElement) if (getComputedStyle(p).overflowX !== "visible") { const c = rect(p); l = Math.max(l, c.left); t = Math.max(t, c.top); r = Math.min(r, c.right); b = Math.min(b, c.bottom); } if (r - l > 1 && b - t > 1) parts.push([e, l, t, r, b]); };  // only what can be seen
  while (walk.nextNode()) { const n = walk.currentNode, e = n.parentElement; if (!n.data.trim() || !seen(e) || e.closest("svg, script, style, option")) continue; const g = document.createRange(); g.selectNodeContents(n); for (const q of g.getClientRects()) add(e, q); }
  for (const e of root.querySelectorAll("*")) {
    const c = getComputedStyle(e); if (!seen(e)) continue;
    if (e.matches("svg.i, input, select, .meter, .btn, .ib")) add(e, rect(e));
    if (e.scrollWidth > e.clientWidth + 1 && c.overflowX !== "visible" && c.textOverflow !== "ellipsis" && !e.matches("nav, input") && !e.closest(".sweep, svg")) say("cut off: " + label(e));
  }
  parts.sort((a, b) => a[2] - b[2]);
  for (let i = 0; i < parts.length; i++) for (let j = i + 1; j < parts.length && parts[j][2] < parts[i][4] - 1; j++) {
    const [e, l, t, r, b] = parts[i], [f, l2, t2, r2, b2] = parts[j];
    if (e !== f && !e.contains(f) && !f.contains(e) && Math.min(r, r2) - Math.max(l, l2) > 2 && Math.min(b, b2) - Math.max(t, t2) > 3 && !(e.closest(".find") && f.closest(".find"))) say(`${label(e)} overlaps ${label(f)}`);
  }
}
addEventListener("load", async () => { try {
  await wait(500);
  for (const p of ["#overview", "#grew", "#clean", "#projects", "#apps", "#duplicates", "#explore", "#files", "#history", "#settings"]) {
    location.hash = p; await wait(400);
    for (const v of p === "#clean" ? [...Object.keys(VERDICTS), "hidden"] : [null]) {
      if (v) { view.verdict = v; await render(true); }
      look(p + (v || "")); document.querySelectorAll("details").forEach(d => d.open = true); await wait(50); look(p + (v || "") + ", opened");
    }
  }
  const long = "long name ".repeat(12) + "x".repeat(150), e = result => ({ title: long, path: long, size: 9e9, freed: 9e9, result, note: long }), one = kind => ({ title: long, path: long, size: 9e9, kind, happens: long, effect: long, warnings: [long] });
  picked.set("C:\\x", 5); const real = window.fetch;
  window.fetch = async (...a) => a[0] === "/api/preview" ? new Response(JSON.stringify({ id: "k", deleted: 9e9, moved: 9e9, crowded: true, items: [one("files"), one("recycle")], skipped: [{ title: long, path: long, reason: long }] })) : real(...a);
  await review(); look("review");
  data.cleaning = { finished: false, results: [], total: 2, current: long }; cleaning(); look("cleaning");
  data.cleaning = { finished: true, results: ["deleted", "recycled", "failed", "kept"].map(e), total: 4 }; cleaning(); look("result"); dlg.close();
  for (const d of [{ stage: "scanning", elapsed: 5 }, { stage: "comparing", comparing: { done: 5, total: 9 } }, { scan: null, wiztree: true }, { scan: null, wiztree: false, error: long }]) { const old = data; data = { ...data, ...d }; await render(); look(JSON.stringify(d).slice(0, 20)); if ($("#arcade")) for (const id in GAMES) { arcade(id); look(id); $("#arcade").play.press(); look(id + ", playing"); } data = old; }
} catch (e) { wrong.push("crashed: " + e.stack); }
  document.documentElement.innerHTML = "<body>RESULT" + btoa(unescape(encodeURIComponent(JSON.stringify([...new Set(wrong)].slice(0, 9))))) + "END</body>"; });
}
"""


def nothing_overlaps(r, box):
    """In a real browser, at any window size: no text or button covers another, runs out of the window or is cut off without a sign."""
    return in_browser(r, box, LAYOUT, [500, 1034, r.randint(520, 1230), r.randint(1231, 1290), r.randint(1291, 2000)], ["word " * 40, "x" * 200])


def everything_keeps_its_own_details(r, box):
    """Saying whether something may be cleaned never changes what else a list says about it, such as its name and title."""
    port = serve(box)
    home = Path(app.HOME)
    for case in range(40):
        places = r.sample(["Videos", "Pictures", "Downloads", "Music", "stuff", "AppData\\Local\\Temp", "AppData\\Local\\npm-cache", "OneDrive"], 5)
        children = {}
        for full in {str(home / p / q) for p in places for q in r.sample(["Clips", "Videos", "a.mp4", "b"], 2)}:
            while full != "C:":
                up, name = A.split(full)
                if name not in [c[0] for c in children.setdefault(up, [])]:
                    children[up].append([name, r.randint(1, 900) * MB, int("." not in name), "2020/01/01"])
                full = up
        sizes = {p: sum(c[1] for c in l) for p, l in children.items()}
        files = [[f"{p}\\{c[0]}", c[1], ""] for p, l in children.items() for c in l]
        app.config = any_settings(r)
        app.scan = app.scan | {"scanned": 10 ** 9 + case, "children": children, "sizes": sizes, "biggest": files, "used": sum(c[1] for c in children["C:"])}
        old = app.scan | {"scanned": 100 + case, "used": 0, "children": {p: [[c[0], c[1] // 2, *c[2:]] for c in l] for p, l in children.items()}}
        app.save_scan(old)
        get = lambda path: json.loads(call(port, "GET", path)[1])
        app.scan["categories"] = [{"id": "media", "size": 1, "groups": [[f"{p}\\{c[0]}", r.randint(1, c[1]), "x"] for p, l in children.items() for c in l]}]
        for path, part, _, whole in get("/api/overview")["scan"]["categories"][0]["groups"]:  # Overview tells the same size as the folder itself
            up, name = A.split(path)
            assert whole == next(i["size"] for i in get("/api/folder?path=" + quote(up))["items"] if i["name"] == name) >= part, path
        for p, l in children.items():  # loose files that are really one file go by its name, with its own size
            loose, title = [c for c in l if not c[2]], "Files in " + A.split(p)[1]
            for share, named in ((sum(c[1] for c in loose), len(loose) == 1), (9999 * MB, False), (MB // 2, False)):
                got = app.group_row(p, share, title)
                assert got == ([f"{p}\\{loose[0][0]}", loose[0][1], loose[0][0], loose[0][1]] if named else [p, share, title, app.size_of(p) or share]), got
        for p in children:
            for want, got in zip(A.folder_view(app.scan, app.rules, p)["items"], get("/api/folder?path=" + quote(p))["items"], strict=True):
                assert want.items() <= got.items(), (want, got)
        diff, shown = A.compare(old, app.scan, app.rules, app.HOME, app.config["grew_min"] << 20), get(f"/api/changes?since={100 + case}")
        for want, got in zip(diff["grew"] + diff["shrank"], shown["grew"] + shown["shrank"], strict=True):
            assert want.items() - {("gone", want["gone"])} <= got.items() and got["missing"] == want["gone"], (want, got)
        for (path, size, _), got in zip(files, get("/api/biggest")["items"], strict=True):
            assert (got["path"], got["name"], got["size"]) == (path, A.split(path)[1], size) and "own" not in got, got


def the_page_holds_up(r, box):
    """In a real browser: names never become page content, the page you open last wins, and a hiccup never leaves a stuck dialog."""
    return in_browser(r, box, HARNESS, [1300])


def in_browser(r, box, script, widths, more=()):
    edge = next((p for v in ("ProgramFiles(x86)", "ProgramFiles") if os.path.isfile(p := rf"{os.environ.get(v, '')}\Microsoft\Edge\Application\msedge.exe")), None)
    if not edge:
        return "skipped, because Microsoft Edge isn't installed"
    import base64
    C.synced_folders = lambda: []
    home, real = box / "home", ["a' data-hacked=' b.bin", "&lt;img data-hacked&gt;.bin"]
    twins = [put(home / d / n, b"same" * MB) for d, n in zip(("Pictures", "Work"), real)]
    names = r.sample(MARKUP, len(MARKUP)) + list(more)
    advice = [{"title": n, "verdict": v, "category": "cache", "path": f"C:\\{n}\\{i}", "size": 5 * MB, "modified": n, "what": n, "effect": n, "how": n, "kept": MB} for i, (n, v) in enumerate(zip(names * 2, ["safe", "review", "unknown", "keep"] * 3))]
    children = {"C:": [[n, 5 * MB, i % 2, n] for i, n in enumerate(names)], str(home): [["Pictures", 5 * MB, 1, ""], ["Work", 5 * MB, 1, ""]]} | {str(t.parent): [[t.name, 36, 0, ""]] for t in twins} | {f"C:\\{n}": [[str(i), 5 * MB, 1, n] for i in range(12)] for n in names}
    up = str(home)
    while up != "C:":  # the folders above it
        up, name = A.split(up)
        children.setdefault(up, []).append([name, 5 * MB, 1, ""])
    port = serve(box, children=children, sizes={"C:": 60 * MB}, advice=advice, biggest=[[f"C:\\{n}", 5 * MB, n] for n in names], repos=[], scanned=time.time() - r.choice([50, 59 * 60, 23 * 3600, 30 * 86400]),
                 categories=[{"id": "cache", "size": 9 * MB, "groups": [[f"C:\\{n}", MB, "Called " + n] for n in names]}],
                 projects=[{"path": f"{home}\\{n}", "size": 9 * MB, "worked": "2020/01/01", "parts": [{"title": n, "effect": n, "path": f"{home}\\{n}\\node_modules", "size": MB}]} for n in names])
    app.apps.listing = lambda scan, home, least: {"items": [{"name": n, "path": f"C:\\{n}", "size": MB, "used": used, "game": True, "how": how} for n in names for used, how in ((0, None), (5, "Settings, " + n))], "until": 5}
    app.keep([f"C:\\{n}\\kept" for n in names], True)
    app.save_scan(app.scan | {"scanned": 100, "used": 0, "children": {}})
    app.DUPLICATES.write_text(json.dumps(D.find([str(t) for t in twins], {"done": 0, "total": 0, "stop": False}) | {"compared": time.time()}), "utf-8")
    for n in names:
        app.history.write(id=n, path=f"C:\\{n}", title="Called " + n, time=1, result="failed", note=n, freed=0, size=5)
    page = (HERE / "index.html").read_text("utf-8")
    at = page.index("\nconst TOKEN")
    app.HERE = box
    put(box / "index.html", (page[:at] + "\n" + script.replace("HOSTILE_FILE", json.dumps(str(twins[0]))) + page[at:]).encode())
    start = lambda w: subprocess.Popen([edge, "--headless=new", "--disable-gpu", "--no-first-run", f"--window-size={w},900", f"--user-data-dir={box / f'edge{w}'}", "--virtual-time-budget=400000", "--dump-dom", f"http://127.0.0.1:{port}/?key={app.TOKEN}"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    runs, wrong = [start(w) for w in widths], []
    try:
        for n, w in enumerate(widths):
            out = runs[n].communicate(timeout=100)[0].decode("utf-8", "replace")
            if not out.strip():  # with many running at once, Edge sometimes closes before it opens the page
                runs[n] = start(w)
                out = runs[n].communicate(timeout=100)[0].decode("utf-8", "replace")
            assert "<body>RESULT" in out[:200], "the page never finished: " + out[:300]
            wrong += json.loads(base64.b64decode(out.split("RESULT")[1].split("END")[0]))
    finally:
        for run in runs:
            run.kill(), run.wait()
    assert not wrong, wrong


PROPERTIES = [only_the_persons_own_or_known_places, nothing_is_lost, settings_are_followed, parts_of_temp_go_alone, settings_are_always_valid, kept_things_are_left_alone, long_paths_never_reach_the_bin, in_the_bin_means_in_the_bin, history_knows_where_things_are, app_dates_are_never_too_old, history_survives_crashes, damaged_scans_are_skipped, any_file_name_can_be_scanned,
              git_never_runs_a_projects_programs, folder_names_are_never_commands, every_request_gets_a_safe_answer, only_the_reviewed_list_runs_once, only_freestorage_is_trusted, work_always_ends,
              closing_waits_and_stop_stays_stopped, goals_are_short_and_safe, duplicates_are_exact, everything_keeps_its_own_details, the_page_holds_up, nothing_overlaps]


def run_one(name, seed):
    def no_bin(*a):
        raise RuntimeError("tests never use the real Recycle Bin")
    ctypes.windll.shell32.SHFileOperationW = ctypes.windll.shell32.SHEmptyRecycleBinW = no_bin
    box = HERE / "data" / f"prop-{os.getpid()}"
    box.mkdir(parents=True)
    try:
        note = {p.__name__: p for p in PROPERTIES}[name](random.Random(seed), box)
        print("ok" if not note else note)
    finally:
        os.chdir(HERE)
        for _ in range(20):  # a browser that is closing can hold its files for a moment
            shutil.rmtree(C.long(str(box)), onexc=lambda f, p, _: (os.path.exists(p) and os.chmod(p, 0o666), f(p)) if f in (os.unlink, os.rmdir) and os.access(p, os.F_OK) and not os.access(p, os.W_OK) else None)
            if not os.path.lexists(C.long(str(box))):
                break
            time.sleep(0.3)


if __name__ == "__main__":
    args = sys.argv[1:]
    seed = int(args.pop(args.index("--seed") + 1)) if "--seed" in args else random.randrange(10 ** 6)
    names = [a for a in args if not a.startswith("--")]
    if "--one" in args:
        run_one(names[0], seed)
        sys.exit()

    def start(p):
        began = time.time()
        try:  # a process each, so they can't disturb each other, and one that hangs is a failure
            ran = subprocess.run([sys.executable, "-B", "-X", "utf8", __file__, "--one", p.__name__, "--seed", str(seed)], capture_output=True, encoding="utf-8", errors="replace", timeout=150)
            said = ran.stdout.strip() if not ran.returncode else "FAILED  " + (ran.stderr.strip().splitlines() or ["no reason given"])[-1][:300]
        except subprocess.TimeoutExpired:
            said = "FAILED  it never ended"
        print(f"{p.__name__.replace('_', ' '):44} {time.time() - began:5.1f}s  {said}", flush=True)
        return not said.startswith("FAILED")

    with ThreadPoolExecutor(6) as pool:
        good = list(pool.map(start, [p for p in PROPERTIES if not names or p.__name__ in names]))
    print(f"{sum(good)} of {len(good)} hold (seed {seed})")
    sys.exit(not all(good))
