"""Decide what may be cleaned, and clean it. Everything that deletes lives in this file."""
import ctypes
import functools
import json
import os
import re
import shutil
import stat
import subprocess
import time
import uuid
import winreg
from concurrent.futures import ThreadPoolExecutor
from ctypes import wintypes
from pathlib import Path

import analyze
from duplicates import unchanged
from rules import CLEAN, COMMANDS, GENERATED, GENERATED_ENDINGS, GROUPS
from settings import DEFAULTS

os.environ["NoDefaultCurrentDirectoryInExePath"] = "1"  # never run a git.exe or npm.cmd that lies in the current folder

APP_DIR = str(Path(__file__).resolve().parent)
DAY = 86400
# Folders Windows expects to exist. Things inside them can go, the folders themselves can't.
SHELL_FOLDERS = {"desktop", "documents", "downloads", "music", "pictures", "videos", "contacts", "favorites", "links", "saved games", "searches", "3d objects"}
LOCK_FILES = {"node_modules": ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb"), "vendor": ("composer.lock",)}
IN_SETTINGS = "To delete it for good instead, change this in Settings."


def to_bin(method):
    return bool(method) and method.startswith("recycle")


# ---------- deciding ----------

SYNCED = re.compile(r"onedrive( - .+)?|dropbox( \(.+\))?|icloud ?(drive|photos)|google ?drive|my drive|nextcloud")


@functools.cache
def synced_folders():
    """Every folder OneDrive syncs, lower case. A team's SharePoint library can have any name."""
    found = []
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\SyncEngines\Providers\OneDrive") as key:
            for i in range(winreg.QueryInfoKey(key)[0]):
                with winreg.OpenKey(key, winreg.EnumKey(key, i)) as one:
                    found.append(winreg.QueryValueEx(one, "MountPoint")[0].rstrip("\\").lower())
    except OSError:
        pass
    return [f for f in found if f]


OUTSIDE = "Outside your user folder. Use File Explorer or uninstall the app."


def is_part(rules, path):
    """Whether this lies in a folder where any part can go alone, by the same rules: temporary files and the caches of browsers, apps and graphics.

    Not in a package cache or a project's packages. Those break when some of it is missing, and uv's manual says so.
    """
    rule, owner = rules.nearest(path)
    return bool(rule) and owner != path and GROUPS.get(rule["pattern"]) in ("temp", "caches")


def group_of(rules, path):
    """The setting that decides how this path is removed."""
    rule, owner = rules.nearest(path)
    return GROUPS.get(rule["pattern"]) if rule and rules.pick(path) != path and (owner == path or is_part(rules, path)) else "own"


def method_for(rules, path, config=DEFAULTS):
    """(method, None) if the app may clean this path, or (None, reason). Settings only change how, never what."""
    low, home = path.lower(), rules.home
    app = APP_DIR.lower()
    if low == app or low.startswith(app + "\\") or app.startswith(low + "\\"):
        return None, "FreeStorage is stored here."
    rule, owner = rules.nearest(path)
    pick = rules.pick(path)
    if pick == path:
        rule = None  # stands on its own, so it goes like the person's own files
    if rule and (owner == path or is_part(rules, path)):
        method, group = CLEAN.get(rule["pattern"]), GROUPS.get(rule["pattern"])
        choice = config[group] if group else None
        if choice == "bin":
            method = {"old": "recycle-old", "files": "recycle-files"}.get(method, "recycle")
        elif group == "parts" and choice == "delete":
            method = "folder"
        if method in COMMANDS and not shutil.which(COMMANDS[method][0][0]):
            method = None
        locks = LOCK_FILES.get(low.rpartition("\\")[2])
        if method == "folder" and choice != "delete" and locks and not any(os.path.exists(os.path.join(os.path.dirname(path), f)) for f in locks):
            method = "recycle"  # nothing proves an install would bring back the same packages
        if method and method != "bin" and not low.startswith(home + "\\"):
            return None, OUTSIDE
        if method:
            return method, None
        return None, "Choose items inside this folder instead." if rule["pattern"] in PERSONAL else rule["how"]
    if rule and pick and rule["pattern"] not in GROUPS:
        return None, f"Part of {analyze.split(pick)[1]}. Choose that whole folder instead."
    if rule and rule["pattern"] not in PERSONAL:
        whole = "Removing only some of it could break it. " if rule["pattern"] in GROUPS else ""
        return None, f"Part of {rule['title']}. {whole}" + ("Clean the whole folder on the Clean up page." if rule["pattern"] in CLEAN else rule["how"])
    # What is left is the person's own files. Those go to the Recycle Bin, unless the person chose otherwise.
    if not low.startswith(home + "\\"):
        return None, OUTSIDE
    parts = low[len(home) + 1:].split("\\")
    if parts[0].startswith("onedrive") or any(SYNCED.fullmatch(p) for p in parts) or any((low + "\\").startswith(s + "\\") for s in synced_folders()):
        return None, "It is synced, so it would also be deleted from the cloud and your other devices. Use the sync app to free up space instead."
    if any(s.startswith(low + "\\") for s in synced_folders()):
        return None, "A synced folder is inside, and it would also be deleted from the cloud. Choose items inside this folder instead."
    if pick != path and (parts[0] == "appdata" or any(p.startswith(".") for p in parts)):
        return None, "Holds app settings. Uninstall the app or clean up inside it."
    if len(parts) == 1 and parts[0] in SHELL_FOLDERS:
        return None, "Choose items inside this folder instead."
    if len(path) > 255:
        return None, "The path is too long to remove safely from here. Use File Explorer."
    return ("delete" if config["own"] == "delete" else "recycle"), None


PERSONAL = {rf"%USERPROFILE%\{n}" for n in ("Downloads", "Videos", "Pictures", "Documents", "Desktop")}


def bin_limit(drive="C:\\"):
    """Largest item the Recycle Bin accepts. Windows erases bigger ones for good, so we refuse them."""
    try:
        name = ctypes.create_unicode_buffer(64)
        if not ctypes.windll.kernel32.GetVolumeNameForVolumeMountPointW(drive, name, 64):
            return 0
        guid = name.value[name.value.index("{"):name.value.index("}") + 1]
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume" + "\\" + guid) as key:
            if winreg.QueryValueEx(key, "NukeOnDelete")[0]:
                return 0
            return winreg.QueryValueEx(key, "MaxCapacity")[0] << 20
    except (OSError, ValueError):
        return 0  # can't tell, so don't risk it


BIN_PATH = 247  # Windows silently erases a folder for good if any path inside is 260 or longer. Stay well below.


def too_long_for_bin(path):
    todo = [path]
    while todo:
        p = todo.pop()
        if len(p.encode("utf-16-le")) // 2 > BIN_PATH:
            return True
        try:
            with os.scandir(long(p)) as it:
                for e in it:
                    full = p + "\\" + e.name
                    if e.is_dir(follow_symlinks=False) and not e.is_junction():
                        todo.append(full)
                    elif len(full.encode("utf-16-le")) // 2 > BIN_PATH:
                        return True
        except NotADirectoryError:
            pass
    return False


def kept_reason(path, kept):
    """Why the person's own keep list protects this path, or None. kept: lower case paths."""
    low = path.lower()
    if is_gone(path, kept):
        return "You chose to keep this. To clean it, open Clean up, Never suggest, and choose Suggest again."
    if any(k.startswith(low + "\\") for k in kept):
        return "Something inside is on your Never suggest list on the Clean up page. Choose other items inside this folder instead."
    return None


def plan(scan, rules, paths, gone, sets=(), kept=(), config=DEFAULTS):
    """What cleaning these paths would do. Nothing is touched. sets: known duplicates, so the last copy is never lost unnoticed."""
    items, skipped, limit = [], [], bin_limit()
    instead = lambda path: IN_SETTINGS if group_of(rules, path) != "own" else "Use File Explorer."
    useful = {a["path"]: a["size"] for a in scan.get("advice", [])}  # without files that would be kept
    picked = []
    for p in sorted(set(paths), key=len):  # parents first, so nested picks count once
        if not any(p.lower().startswith(q.lower() + "\\") for q in picked):
            picked.append(p)
    for path in picked:
        parent, _, name = path.rpartition("\\")
        entry = next((c for c in scan["children"].get(parent, []) if c[0] == name), None)
        method, reason = method_for(rules, path, config) if entry else (None, "It isn't in the last scan.")
        if entry and (mine := kept_reason(path, kept)):
            method, reason = None, mine
        elif entry and is_gone(path, gone):
            method, reason = None, "Already cleaned since the last scan."
        elif method and not os.path.lexists(path):
            method, reason = None, "It is no longer there."
        elif method and os.path.realpath(path).lower() != path.lower():
            method, reason = None, "It is a link to somewhere else."
        elif method not in (None, "recycle", "delete") and not os.path.isdir(path) and not is_part(rules, path):
            method, reason = None, "It is a file with the name of a folder that can be rebuilt. Use File Explorer."
        elif to_bin(method) and entry[1] > limit:
            method, reason = None, f"Larger than your Recycle Bin allows ({limit >> 30} GB), so it couldn't be restored. " + instead(path)
        if not method:
            skipped.append({"path": path, "title": name, "reason": reason})
            continue
        rule, owner = rules.nearest(path)
        part = is_part(rules, path)
        pick = rules.pick(path) == path
        own = rule if rule and not pick and (owner == path or part) else None
        effect = rule["effect"] if own or pick else None
        if part and method.endswith("old"):
            effect += f" Files from the last {'day' if config['temp_days'] == 1 else f'{config['temp_days']} days'} and files in use stay."
        items.append({"path": path, "title": own["title"] if own and not part else name, "size": useful.get(path, entry[1]), "method": method,
                      "personal": not own,
                      "kind": "command" if method in COMMANDS else "recycle" if to_bin(method) else method,
                      "effect": effect})
    with ThreadPoolExecutor(8) as pool:
        moving = [i for i in items if i["method"] == "recycle"]
        for i, bad in zip(moving, pool.map(lambda i: safe_check(i["path"]), moving)):
            if bad:
                items.remove(i)
                skipped.append({"path": i["path"], "title": i["title"], "reason": bad if i["personal"] else f"{bad} {IN_SETTINGS}"})
    # Together they must fit too, or Windows erases the first ones to make room for the last.
    room = limit
    for i in sorted((i for i in items if to_bin(i["method"])), key=lambda i: i["size"]):
        room -= i["size"]
        if room < 0:
            items.remove(i)
            skipped.append({"path": i["path"], "title": i["title"], "reason": f"Your selection is more than the Recycle Bin holds ({limit >> 30} GB). Clean this one separately, after you empty the bin."})
    mine = [i for i in items if i["personal"]]  # not packages, which can be installed again
    with ThreadPoolExecutor(8) as pool:
        for i, found in zip(mine, pool.map(lambda i: unsaved(i["path"], scan), mine)):
            i["warnings"] = found
    owner = lambda c: next((i for i in mine if c["path"] == i["path"] or c["path"].startswith(i["path"] + "\\")), None)
    last = {}  # item path -> names in it that would have no copy left
    for copies in sets:
        going = [(c, owner(c)) for c in copies]
        safe = any(not i and unchanged(c) for c, i in going)
        for c, i in going:
            if i and i["path"] == c["path"] and not unchanged(c):
                i["warnings"].append("It changed after the files were compared, so it may no longer be a copy.")
            elif i and not safe:
                last.setdefault(i["path"], []).append(c["path"].rpartition("\\")[2])
    for i in mine:
        if names := last.get(i["path"]):
            i["warnings"].append(f"No other copy of {names[0]}{f' and {len(names) - 1} more' if len(names) > 1 else ''} would be left.")
    # Empty the bin before anything new goes into it, so what we move there stays restorable.
    items.sort(key=lambda i: (0 if i["method"] == "bin" else 2 if to_bin(i["method"]) else 1, -i["size"]))
    moved = sum(i["size"] for i in items if to_bin(i["method"]))
    in_bin = 0 if any(i["method"] == "bin" for i in items) else bin_size()
    return {"items": items, "skipped": skipped, "deleted": sum(i["size"] for i in items) - moved, "moved": moved,
            "crowded": bool(moved) and moved + in_bin > limit}


def safe_check(path):
    """Why the Recycle Bin can't be trusted with this, or None."""
    try:
        return "Some file paths inside are too long for the Recycle Bin, so it couldn't be restored. For a project, clean what can be rebuilt first, then try again." if too_long_for_bin(path) else None
    except OSError:
        return "Some folders inside can't be read. Close apps that use it and try again."


# Git runs programs that a repository's own settings name, and a downloaded project can come with any settings.
# So Git is only asked about repositories where every setting is on this list. None of these can start anything.
PLAIN_SETTINGS = re.compile(r"core\.(repositoryformatversion|filemode|bare|logallrefupdates|symlinks|ignorecase|autocrlf|eol|safecrlf|longpaths|precomposeunicode|hidedotfiles|protectntfs|hookspath)"
                            r"|remote\..*\.(url|pushurl|fetch|prune|tagopt|gh-resolved)|branch\..*|user\.(name|email)|submodule\..*\.(url|active)|submodule\.active"
                            r"|init\.defaultbranch|pull\.(rebase|ff)|push\.(default|autosetupremote)|lfs\.repositoryformatversion", re.I | re.S)


def plain_repository(repo):
    """Whether Git can look at this repository without starting a program or reaching another computer."""
    def follow(base, file, prefix=""):  # a .git file and commondir both point to another folder
        with open(file, encoding="utf-8", errors="replace") as f:
            return os.path.normpath(os.path.join(base, f.read(4096).strip().removeprefix(prefix).strip()))

    folder = os.path.join(repo, ".git")
    if os.path.islink(folder):
        return False
    if os.path.isfile(folder):
        folder = follow(repo, folder, "gitdir:")
    if not folder.startswith("\\\\") and os.path.isfile(os.path.join(folder, "commondir")):
        folder = follow(folder, os.path.join(folder, "commondir"))
    if folder.startswith("\\\\") or os.path.exists(os.path.join(folder, "objects", "info", "alternates")):
        return False
    config = os.path.join(folder, "config")
    if os.path.islink(config):
        return False
    # Git reads the file itself, so nothing can look different to it later. With --file it ignores includes.
    names = git(os.environ["SystemRoot"], "config", "--file", config, "--list", "--name-only", "-z").split("\0")
    return all(PLAIN_SETTINGS.fullmatch(n) for n in names if n)


def git(repo, *args):
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    # Read-only and offline. The ceiling stops Git from answering for a parent folder when this repository is broken.
    env |= {"GIT_CEILING_DIRECTORIES": os.path.dirname(repo), "GIT_OPTIONAL_LOCKS": "0", "GIT_TERMINAL_PROMPT": "0", "GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": "none"}
    ran = subprocess.run([shutil.which("git"), "-C", repo, "-c", "core.fsmonitor=false", "-c", "core.hooksPath=NUL", "-c", "safe.bareRepository=explicit", *args], env=env, capture_output=True, encoding="utf-8", errors="replace",
                         timeout=20, stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    if ran.returncode:
        raise RuntimeError(ran.stderr.strip())
    return ran.stdout


def only_here(repo):
    """What this repository holds that its remote doesn't, as far as this laptop knows."""
    count = lambda n, one, many: f"{n:,} {one if n == 1 else many}"
    if not shutil.which("git"):
        return ["Git isn't installed, so unsaved work couldn't be checked."]
    try:
        if not plain_repository(repo):
            return ["Its Git settings could start other programs, so FreeStorage didn't open it. Unsaved work wasn't checked."]
        # Submodules are repositories too, and are checked on their own. Looking inside them from here would use their settings.
        changed, ignored, entries = 0, [], iter(git(repo, "status", "--porcelain=v1", "-z", "--ignored", "--ignore-submodules=dirty").split("\0"))
        for e in entries:
            if e[:2] == "!!":
                name = e[3:].rstrip("/").rpartition("/")[2]
                if not any(p.lower() in GENERATED for p in e[3:].split("/")) and not name.lower().endswith(GENERATED_ENDINGS):
                    ignored.append(name)
            elif e:
                changed += 1
                if e[0] in "RC":
                    next(entries)  # the old name of a renamed file
        out = []
        if not git(repo, "remote").strip():
            out.append("Never uploaded to GitHub or another remote. This may be the only copy.")
        elif n := int(git(repo, "rev-list", "--count", "--exclude=refs/stash", "--all", "--not", "--remotes")):
            out.append(f"{count(n, 'commit was', 'commits were')} never pushed.")
        if changed:
            out.append(f"{count(changed, 'change was', 'changes were')} never committed.")
        if n := len(git(repo, "stash", "list").splitlines()):
            out.append(f"{count(n, 'stash exists', 'stashes exist')} only on this laptop.")
        if ignored:
            out.append(f"{count(len(ignored), 'item that Git ignores exists', 'items that Git ignores exist')} only here, such as {sorted(ignored, key=lambda n: not n.startswith('.env'))[0]}.")
        return out
    except (OSError, RuntimeError, ValueError, StopIteration, subprocess.TimeoutExpired):
        return ["Git couldn't read this repository, so unsaved work couldn't be checked."]


def unsaved(path, scan):
    """Reasons why moving this folder could lose work that exists nowhere else."""
    inside = lambda p, q: p == q or p.startswith(q + "\\")
    repos = [r for r in scan.get("repos", []) if inside(r, path)]
    out = [(f"{r[len(path) + 1:]}: " if r != path else "") + w for r in repos for w in only_here(r)]
    loose = [p for p in scan.get("projects", []) if inside(p["path"], path) and not any(inside(r, p["path"]) for r in repos)]
    if loose:
        out.append("Not in Git, so this may be the only copy." if loose[0]["path"] == path else f"{len(loose)} project{'s' if len(loose) > 1 else ''} inside {'are' if len(loose) > 1 else 'is'} not in Git, so this may be the only copy.")
    return out


def suggest(advice, need, now=None):
    """The shortest, safest list that frees `need` bytes: safe things first, then things that can be rebuilt.

    The person's own files are never picked, only offered as ideas when the rest isn't enough.
    """
    month_ago = time.strftime("%Y/%m/%d", time.localtime((now or time.time()) - 30 * DAY))
    open_items = [a for a in advice if not a["gone"]]

    def tier(a):
        if not a["can"] or a.get("personal") or to_bin(a["method"]) and not a.get("chosen"):  # chosen: rebuildable, but the person prefers the bin
            return None
        if a["verdict"] == "safe":
            return 0
        return 1 if a["modified"] < month_ago else 2  # projects touched lately come last

    tiers = [[], [], []]
    taken = []
    for a in sorted(open_items, key=lambda a: len(a["path"])):  # parents first: a folder inside another counts once
        if tier(a) is not None and not any(a["path"].lower().startswith(t + "\\") for t in taken):
            taken.append(a["path"].lower())
            tiers[tier(a)].append(a)

    picked, left = [], need
    for group in tiers:
        group.sort(key=lambda a: -a["size"])
        while group and left > 0:
            enough = [a for a in group if a["size"] >= left]
            best = enough[-1] if enough else group[0]  # the smallest that finishes the job, or else the biggest
            group.remove(best)
            picked.append(best)
            left -= best["size"]
    # Drop what turned out not to be needed, riskiest and smallest first.
    for a in sorted(picked, key=lambda a: (-tier(a), a["size"])):
        if left + a["size"] <= 0:
            picked.remove(a)
            left += a["size"]

    ideas = []
    if left > 0:
        for a in sorted(open_items, key=lambda a: -a["size"]):
            low = a["path"].lower()
            if tier(a) is None and a["verdict"] in ("review", "unknown") and not any(low.startswith(i["path"].lower() + "\\") or i["path"].lower().startswith(low + "\\") for i in ideas):
                ideas.append(a)
    return {"items": picked, "total": need - left, "short": max(0, left), "ideas": ideas[:6]}


def is_gone(path, gone):
    low = path.lower()
    return any(low == g or low.startswith(g + "\\") for g in gone)


# ---------- cleaning ----------

def long(path):
    return "\\\\?\\" + path


def delete_files(root, keep_newer_than=0, into=None, only=None):
    """Delete the contents of root, or just the one named `only`, or move them to the folder `into`. Leaves links, new files and files in use. Returns (freed, kept)."""
    cutoff, freed, kept = time.time() - keep_newer_than, 0, 0

    def walk(folder, only=None):
        nonlocal freed, kept
        with os.scandir(folder) as it:
            entries = [e for e in it if only in (None, e.name)]
        for e in entries:
            try:
                st = e.stat(follow_symlinks=False)
                recent = keep_newer_than and max(st.st_mtime, st.st_birthtime) > cutoff
                if e.is_symlink() or e.is_junction():
                    kept += 1
                elif e.is_dir(follow_symlinks=False):
                    walk(e.path)
                    if not recent and not any(os.scandir(e.path)):
                        os.rmdir(e.path)
                elif recent:
                    kept += 1
                else:
                    if not into:
                        os.unlink(e.path)
                    else:
                        target = into + e.path[len(long(root)):]
                        if len(target.encode("utf-16-le")) // 2 > BIN_PATH:
                            raise OSError("too long for the Recycle Bin")
                        try:
                            os.rename(e.path, long(target))
                        except FileNotFoundError:
                            os.makedirs(long(os.path.dirname(target)), exist_ok=True)
                            os.rename(e.path, long(target))
                    freed += st.st_size
            except OSError:
                kept += 1

    walk(long(root), only)
    return freed, kept


def delete_folder(path):
    """Rename first: Windows refuses while any file inside is open, so an app in use is never half deleted."""
    doomed = f"{path}.freestorage-{uuid.uuid4().hex[:6]}"
    for attempt in range(10):  # antivirus and indexing can hold a file for a moment
        try:
            os.rename(long(path), long(doomed))
            break
        except PermissionError:
            time.sleep(0.1)
    else:
        raise RuntimeError("An app is using it. Close the app and try again.")
    left = []

    def retry(func, p, _):
        try:
            os.chmod(p, stat.S_IWRITE)  # read-only files can't be deleted on Windows
            func(p)
        except OSError:
            left.append(p)

    shutil.rmtree(long(doomed), onexc=retry)
    if left:
        raise RuntimeError(f"{len(left)} items couldn't be deleted. They are in {doomed}")


def delete_own(path):
    if os.path.isdir(path):
        return delete_folder(path)
    try:
        os.chmod(path, stat.S_IWRITE)
        os.unlink(path)
    except PermissionError:
        raise RuntimeError("An app is using it. Close the app and try again.") from None


def recycle_files(item, keep_newer_than, root, only):
    """Move what isn't in use to the bin as one folder, because the folder itself has to stay. Returns (result, freed, note)."""
    into = item["bin"]
    moved, kept = delete_files(root, keep_newer_than, into, only)
    note = f"Kept {kept:,} new or in-use item{'s' if kept != 1 else ''}. " if kept else ""
    if not os.path.isdir(into):
        return "kept", 0, note or None
    try:
        restorable = recycle(into)
    except RuntimeError as e:
        delete_files(into, into=root)
        try:
            os.rmdir(into)
        except OSError:
            raise RuntimeError(f"{e} What couldn't be put back is in {into}") from e
        raise RuntimeError(f"{e} Everything was put back.") from e
    item["size"] = moved
    if not restorable:
        return "deleted", moved, note + "Windows deleted this for good instead of moving it to the Recycle Bin."
    return "recycled", 0, note + f"In the bin it is called {into.rpartition(chr(92))[2]}."


def run_command(method, path):
    argv, env = COMMANDS[method]
    ran = subprocess.run([shutil.which(argv[0]), *argv[1:]], env=os.environ | {k: v.replace("{path}", path) for k, v in env.items()},
                         capture_output=True, text=True, errors="replace", timeout=600, stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)
    if ran.returncode:
        lines = (ran.stderr or ran.stdout).strip().splitlines()
        raise RuntimeError(f"{argv[0]} couldn't clean it: {lines[-1][:200] if lines else 'no reason given'}")


class SHFILEOPSTRUCTW(ctypes.Structure):
    _fields_ = [("hwnd", wintypes.HWND), ("wFunc", wintypes.UINT), ("pFrom", ctypes.c_void_p), ("pTo", ctypes.c_void_p), ("fFlags", wintypes.WORD),
                ("fAnyOperationsAborted", wintypes.BOOL), ("hNameMappings", ctypes.c_void_p), ("lpszProgressTitle", wintypes.LPCWSTR)]


class SHQUERYRBINFO(ctypes.Structure):
    _fields_ = [("cbSize", wintypes.DWORD), ("i64Size", ctypes.c_int64), ("i64NumItems", ctypes.c_int64)]


def recycle(path):
    """Returns False if Windows deleted it for good after all."""
    if bad := safe_check(path):
        raise RuntimeError(bad)
    started = time.time()
    source = ctypes.create_unicode_buffer(path + "\0")  # the list of files ends with two nulls
    # delete; allow undo, no confirmation, silent, no error box, but do ask if Windows would erase it for good
    op = SHFILEOPSTRUCTW(None, 3, ctypes.addressof(source), None, 0x40 | 0x10 | 0x4 | 0x400 | 0x4000, False, None, None)
    code = ctypes.windll.shell32.SHFileOperationW(ctypes.byref(op))
    if code or op.fAnyOperationsAborted or os.path.lexists(path):
        raise RuntimeError("Windows couldn't move it to the Recycle Bin. A file in it may be open.")
    return in_bin(path, started)


def in_bin(path, since, drive="C:\\"):
    """Whether the bin holds this path, put there after `since`. Counting items isn't enough: a full bin drops an old one for each new one."""
    for _ in range(10):  # Windows can hold the index files for a moment
        if any(p == path.lower() for p, _, _ in bin_records(drive, since)):
            return True
        time.sleep(0.1)
    return False


def bin_records(drive="C:\\", since=0):
    """(original path in lower case, when it was removed, where it is now) for each item in the bin."""
    try:
        owners = [o.path for o in os.scandir(drive + "$Recycle.Bin")]
    except OSError:
        return
    for owner in owners:
        try:
            index = [e.path for e in os.scandir(owner) if e.name.startswith("$I") and e.stat().st_mtime > since - 5]
        except OSError:
            continue  # another account's bin
        for file in index:
            try:
                with open(file, "rb") as f:
                    raw = f.read()  # version, size and time in 8 bytes each, then from version 2 the length in 4, then the path
            except OSError:
                continue
            if len(raw) > 28:
                yield (raw[28 if raw[0] > 1 else 24:].decode("utf-16-le", "replace").split("\0")[0].lower(), int.from_bytes(raw[16:24], "little") / 1e7 - 11644473600,
                       os.path.join(owner, "$R" + os.path.basename(file)[2:]))


def where_now(entries, drive="C:\\"):
    """{entry id: "bin", "back" or "left"} for what was recycled: still in the bin, in its old place again, or neither."""
    moved = [e | {"path": e["bin"]} if isinstance(e.get("bin"), str) else e for e in entries if e["result"] == "recycled"]
    if not moved:
        return {}
    records, out = list(bin_records(drive)), {}
    for e in moved:
        low = e["path"].lower()
        later = min((o["time"] for o in moved if o["path"].lower() == low and o["time"] > e["time"]), default=float("inf"))
        there = any(p == low and e["time"] - 5 <= when < later - 5 and os.path.lexists(now) for p, when, now in records)
        out[e["id"]] = "bin" if there else "back" if os.path.lexists(e["path"]) else "left"
    return out


def bin_info(drive="C:\\"):
    info = SHQUERYRBINFO(cbSize=ctypes.sizeof(SHQUERYRBINFO))
    ctypes.windll.shell32.SHQueryRecycleBinW(drive, ctypes.byref(info))  # leaves zeros if it fails
    return info


def bin_size(drive="C:\\"):
    return bin_info(drive).i64Size


def empty_bin(drive="C:\\"):
    if bin_size(drive) == 0:
        return
    code = ctypes.windll.shell32.SHEmptyRecycleBinW(None, drive, 0x1 | 0x2 | 0x4)  # no confirmation, progress or sound: we already asked
    if code:
        raise RuntimeError("Windows couldn't empty the Recycle Bin. Try it from the desktop.")


def clean_one(item, home, config=DEFAULTS):
    """Returns (result, freed bytes, note)."""
    path, method, note = item["path"], item["method"], None
    if method == "bin":
        before = bin_size()
        empty_bin()
        return "deleted", max(0, before - bin_size()), None
    # Last line of defence, whatever the plan says.
    if not path.lower().startswith(home.lower() + "\\") or os.path.realpath(path).lower() != path.lower():
        raise RuntimeError("Skipped, because it isn't a normal folder in your user folder.")
    # The list may have been reviewed a while ago, so decide again with fresh eyes. A lock file may be gone, for example.
    rules = analyze.Rules(home)
    part = is_part(rules, path)
    if method_for(rules, path, config)[0] != method or not (os.path.lexists(path) if part or method in ("recycle", "delete") else os.path.isdir(path)):
        raise RuntimeError("It changed after you reviewed it, so it was left alone. Review it again.")
    if method == "recycle":
        if not recycle(path):
            return "deleted", item["size"], "Windows deleted this for good instead of moving it to the Recycle Bin."
        return "recycled", 0, None
    newest = DAY * config["temp_days"] if method.endswith("old") else 0
    root, only = os.path.split(path) if part else (path, None)
    if to_bin(method):
        return recycle_files(item, newest, root, only)
    if method in ("old", "files"):
        freed, kept = delete_files(root, newest, only=only)
        if kept:
            note = f"Kept {kept:,} new or in-use item{'s' if kept != 1 else ''}."
        return ("deleted" if freed or not kept else "kept"), freed, note
    before = shutil.disk_usage(path[:3]).free
    if method == "folder" and not part:
        delete_folder(path)
    elif method in ("folder", "delete"):
        delete_own(path)
    else:
        run_command(method, path)
    # Other apps write to the disk meanwhile, so never claim more than the scan saw.
    return "deleted", min(item["size"], max(0, shutil.disk_usage(path[:3]).free - before)), None


class History:
    """One JSON line before each item and one after, so a crash still leaves a trace."""

    def __init__(self, file):
        self.file = Path(file)

    def write(self, **entry):
        self.file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.file, "a", encoding="utf-8") as f:
            f.write("\n" + json.dumps(entry) + "\n")  # starts on a new line, even after one that a crash cut short
            f.flush()
            os.fsync(f.fileno())

    def read(self):
        """Newest first."""
        entries = {}
        if self.file.is_file():
            for line in self.file.read_text("utf-8", errors="replace").splitlines():
                try:
                    e = json.loads(line)
                    entries.setdefault(e["id"], {}).update(e)
                except (ValueError, KeyError, TypeError):
                    continue  # a line cut short by a crash
        return [e for e in reversed(entries.values()) if isinstance(e.get("path"), str) and {"title", "time", "result"} <= e.keys()]


def clean(items, home, history, progress, config=DEFAULTS):
    for item in items:
        progress["current"] = item["path"]
        entry = {"id": uuid.uuid4().hex, "time": time.time(), "result": "interrupted", "freed": 0, "note": None,
                 **{k: item[k] for k in ("path", "title", "size", "kind")}}
        if item["method"] in ("recycle-old", "recycle-files"):
            entry["bin"] = item["bin"] = f"{item['path']}.freestorage-{uuid.uuid4().hex[:6]}"
            entry["note"] = f"FreeStorage stopped halfway. If files are missing, look in {item['bin']}"
        history.write(**entry)  # if this fails, nothing is deleted without a record
        try:
            result, freed, note = clean_one(item, home, config)
        except subprocess.TimeoutExpired:
            result, freed, note = "failed", 0, "The clean command took longer than 10 minutes, so it was stopped."
        except Exception as e:
            result, freed, note = "failed", 0, str(e)
        entry.update(result=result, freed=freed, note=note, size=item["size"])
        history.write(id=entry["id"], result=result, freed=freed, note=note, size=item["size"])
        progress["results"].append(entry)
