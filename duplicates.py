"""Find the person's own files that have identical contents. Read-only."""
import hashlib
import os
import re
import stat
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from rules import CATEGORY_NAMES, TOOL_FOLDERS

BLOCK = 1 << 16
IN_CLOUD = stat.FILE_ATTRIBUTE_OFFLINE | 0x40000 | 0x400000  # reading these would download them
PROGRAM = (".dll", ".pyd", ".so", ".sys", ".node", ".ocx", ".lib", ".a")
COPY_NAME = re.compile(r"( - copy( \(\d+\))?| copy( \d+)?| ?\(\d+\))(\.[^.]*)?$", re.I)

SET_ASIDE = {"downloads", "desktop", "archive", "archives", "archived", "arsip", "backup", "backups", "old", "lama"}  # a copy elsewhere is more likely the one in use


def candidates(scan, rules, allowed, least=0):
    """Files worth comparing. Projects, games and programs are left out, because they need their own copies."""
    home, projects = rules.home, {p["path"].lower() for p in scan.get("projects", [])}
    holding = lambda ends: {d.lower() for d, items in scan["children"].items() if any(not i[2] and i[0].lower().endswith(ends) for i in items)}
    programs = holding(PROGRAM)
    for place in (home + "\\downloads\\", home + "\\desktop\\"):  # one program file makes the whole unpacked folder a program
        programs |= {place + d[len(place):].split("\\")[0] for d in holding(PROGRAM + (".exe", ".msi")) if d.startswith(place)}
    found = []
    for folder, items in scan["children"].items():
        low = folder.lower()
        if not (low + "\\").startswith(home + "\\"):
            continue
        parts = low[len(home) + 1:].split("\\")
        above = {home + "\\" + "\\".join(parts[:n]) for n in range(1, len(parts) + 1)}
        # A stray .dll straight in Downloads doesn't make all of Downloads a program.
        if parts[0] == "appdata" or any(p.startswith(".") for p in parts) or parts[0] in TOOL_FOLDERS or not CATEGORY_NAMES["games"].isdisjoint(parts) or above & projects or (above - {home + "\\" + parts[0]}) & programs:
            continue
        found += [folder + "\\" + i[0] for i in items if not i[2] and i[1] >= least and allowed(folder + "\\" + i[0])]
    return found


def unchanged(copy):
    try:
        s = os.stat(copy["path"])
        return s.st_size == copy["size"] and s.st_mtime_ns == copy["changed"]
    except OSError:
        return False


def keep_first(copy):
    """Sorts the copy most worth keeping to the front."""
    folder, _, name = copy["path"].lower().rpartition("\\")
    return bool(COPY_NAME.search(name)), not SET_ASIDE.isdisjoint(re.split(r"[\W_]+", folder)), copy["created"], len(folder), folder


def find(paths, progress):
    """Sets of identical files, most space to win first. progress: {"done", "total", "stop"}, in bytes."""
    skipped = 0

    def groups(files, key):
        """Files that share a key with another one. Unreadable files are skipped."""
        nonlocal skipped
        by = defaultdict(list)
        with ThreadPoolExecutor(4) as pool:
            for f, k in zip(files, pool.map(key, files)):
                if k is None:
                    skipped += not progress["stop"]
                else:
                    by[k].append(f)
        return [g for g in by.values() if len(g) > 1]

    def ends(f):
        if progress["stop"]:
            return None
        try:
            with open(f["path"], "rb") as file:
                h = hashlib.sha256()
                for at in (0, f["size"] // 2, max(0, f["size"] - BLOCK)):
                    file.seek(at)
                    h.update(file.read(BLOCK))
                return f["size"], h.digest()
        except OSError:
            return None

    def whole(f):
        try:
            h = hashlib.sha256()
            with open(f["path"], "rb", buffering=0) as file:
                while block := file.read(1 << 20):
                    if progress["stop"]:
                        return None
                    h.update(block)
                    progress["done"] += len(block)  # ponytail: threads may lose a step here; it only moves the bar
            return h.digest() if unchanged(f) else None
        except OSError:
            return None

    by_size, seen = defaultdict(list), set()
    for path in paths:
        try:
            s = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISREG(s.st_mode) or s.st_file_attributes & IN_CLOUD or not s.st_size or (s.st_dev, s.st_ino) in seen:
            continue  # a second name for the same file takes no extra space
        seen.add((s.st_dev, s.st_ino))
        by_size[s.st_size].append({"path": path, "size": s.st_size, "changed": s.st_mtime_ns, "created": s.st_birthtime})
    alike = groups([f for g in by_size.values() if len(g) > 1 for f in g], ends)
    progress["total"] = sum(f["size"] for g in alike for f in g)
    same = groups([f for g in alike for f in g], whole)
    if progress["stop"]:
        return None
    sets = [sorted(g, key=keep_first) for g in same]
    return {"sets": sorted(sets, key=lambda g: -g[0]["size"] * (len(g) - 1)), "skipped": skipped}
