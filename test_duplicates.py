"""Run: python test_duplicates.py   (only touches throwaway files under data/)"""
import os
import shutil
from pathlib import Path

import analyze as A
import clean as C
import duplicates as D

MB = 1 << 20
box = Path(C.APP_DIR) / "data" / f"dup-{os.getpid()}"
home = box / "home"
data = os.urandom(MB)


def put(rel, content=data):
    f = home / rel
    f.parent.mkdir(parents=True, exist_ok=True)
    f.write_bytes(content)
    return str(f)


C.APP_DIR = "Z:\\elsewhere"
try:
    one = put("Pictures/trip.jpg")
    two, three = put("Downloads/trip (1).jpg"), put("Backup/old/trip.jpg")
    nearly = bytearray(data)
    nearly[MB // 4] ^= 1  # one byte apart, away from the parts that are checked first
    put("Pictures/almost.jpg", bytes(nearly)), put("Pictures/shorter.jpg", data[:-1])
    os.link(one, home / "Pictures" / "hardlink.jpg")
    skip = ["app/a.jpg", "app/x.dll", "app/res/b.jpg", "site/img/c.jpg", "Games/g/d.jpg", "flutter/e.jpg", "AppData/Local/X/f.jpg", ".hidden/g.jpg", "OneDrive/h.jpg"]
    skip = ["tools/" + p if p.startswith("app/") else p for p in skip] + ["Downloads/sdk/lib/x.dll", "Downloads/sdk/art/i.jpg", "Downloads/setup/cd/disk1.msi", "Downloads/setup/docs/k.jpg", "knime-workspace/j.jpg"]
    for p in skip:
        put(p)
    put("Downloads/stray.dll", b"x" * MB)
    children = {}
    for f in home.rglob("*"):
        children.setdefault(str(f.parent), []).append([f.name, MB, 0 if f.is_file() else 1, ""])
    scan, rules = {"children": children, "projects": [{"path": str(home / "site")}]}, A.Rules(str(home))
    paths = D.candidates(scan, rules, lambda p: C.method_for(rules, p)[0] == "recycle")
    assert not [p for p in D.candidates(scan, rules, lambda p: True) if "\\appdata\\" in p.lower()], "app data is left out, even what can be cleaned"
    assert not [p for p in paths if p[len(str(home)) + 1:].replace("\\", "/") in skip], "programs, projects, games, tools, app data and OneDrive are left out"

    progress = {"done": 0, "total": 0, "stop": False}
    found = D.find(paths, progress)
    assert [[c["path"] for c in s] for s in found["sets"]] in ([[one, three, two]], [[str(home / "Pictures" / "hardlink.jpg"), three, two]]), found["sets"]
    one = found["sets"][0][0]["path"]
    assert progress["done"] == progress["total"] == 4 * MB
    assert D.find(paths, {"done": 0, "total": 0, "stop": True}) is None

    names = ["b.txt", "b (2).txt", "b - Copy.txt", "b copy 2.txt"]
    assert [bool(D.COPY_NAME.search(n)) for n in names] == [False, True, True, True]

    copy = lambda path, created: {"path": "C:\\Users\\me\\" + path, "created": created}
    best = lambda *c: min(c, key=D.keep_first)["path"][12:]
    assert best(copy(r"TA\_arsip_salah\m.bin", 1), copy(r"TA\out\m.bin", 2)) == r"TA\out\m.bin", "the copy in use beats an older archived one"
    assert best(copy(r"Older\m.bin", 1), copy(r"Threshold\m.bin", 2)) == r"Older\m.bin", "only whole words count"

    # the last copy is never lost without a warning
    warned = lambda *p: {i["title"]: len(i["warnings"]) for i in C.plan(scan, rules, list(p), (), found["sets"])["items"]}
    assert warned(two, three) == {"trip (1).jpg": 0, "trip.jpg": 0}
    assert all(warned(one, two, three).values()) and warned(one, two, str(home / "Backup"))["Backup"] == 1, "also when a whole folder goes"
    folder = C.plan(scan, rules, [one, two, str(home / "Backup")], (), found["sets"] * 3)["items"]
    assert "and 2 more" in next(i for i in folder if i["title"] == "Backup")["warnings"][0], "one line per folder, not one per file"
    Path(one).write_bytes(b"edited")
    assert all(warned(two, three).values()), "an edited file no longer counts as the copy that stays"
    assert warned(two) == {"trip (1).jpg": 0} and warned(one)[Path(one).name] == 1
finally:
    shutil.rmtree(box)
print("ok")
