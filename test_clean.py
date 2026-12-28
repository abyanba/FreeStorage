"""Run: python test_clean.py   (only touches throwaway files under data/; add --recycle to also send one small test file to the Recycle Bin)"""
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import analyze as A
import clean as C
from rules import CLEAN, COMMANDS, RULES

assert set(CLEAN) <= {r[0] for r in RULES}, "every cleaning method must belong to a rule"
assert not [r[0] for r in RULES if r[2] == "keep" and r[0] in CLEAN], "keep rules must never be cleanable"

# --- what may be cleaned (no files involved) ---
H = r"C:\Users\me"
R = A.Rules(H, lambda p: True)
can = lambda p: C.method_for(R, p)[0]
for p in ["C:", r"C:\Windows", r"C:\Windows\Temp", r"C:\Windows\System32\a.dll", r"C:\pagefile.sys", r"C:\Program Files\App", r"C:\Users", r"C:\Users\other\x", r"C:\stuff",
          H, H + r"\AppData", H + r"\AppData\Local", H + r"\AppData\Local\Unknown", H + r"\AppData\Local\Programs\App", H + r"\.ssh", H + r"\.ssh\id_rsa", H + r"\.config",
          H + r"\Downloads", H + r"\Documents", H + r"\Music", H + r"\OneDrive - Uni\a.pdf", H + r"\work\.git", H + r"\.android\avd", H + r"\AppData\Local\uv\cache\archive-v0", H + r"\.gradle\caches\modules-2", H + r"\work\site\node_modules\react",
          C.APP_DIR, C.APP_DIR + r"\data", str(Path(C.APP_DIR).parent)]:
    assert can(p) is None, p
assert can(r"C:\$Recycle.Bin") == "bin" and can(H + r"\AppData\Local\Temp") == can(H + r"\AppData\Local\Temp\one.tmp") == "old"
assert can(H + r"\AppData\Local\D3DSCache\a\b.idx") == "files", "part of a graphics cache can go alone"
assert can(H + r"\AppData\Local\Microsoft\Edge\User Data\Default\Cache\Cache_Data\f_01") == can(H + r"\AppData\Roaming\Code\CachedExtensionVSIXs\a") == "folder", "part of a browser or app cache can go alone"
assert can(H + r"\Downloads\setup.exe") == can(H + r"\Games\Big") == can(H + r"\work\.venv") == "recycle"
assert can(H + r"\work\site\node_modules") == "recycle", "without a lock file it must stay restorable"
no_unity = A.Rules(H, lambda p: "ProjectVersion" not in p)
assert can(H + r"\game\Library") == "folder" and no_unity.own(H + r"\work\library") is None, "only Unity's Library can be rebuilt"
assert R.own(H + r"\Downloads\sdk\VSCode\resources\app\node_modules") is None, "packages inside an app are not a project"
assert can(H + r"\AppData\Local\Microsoft\Edge\User Data\Default\Cache") == "folder"

for p in [r".android\avd\Phone.avd", r"AppData\Local\Android\Sdk\ndk", r"AppData\Local\Android\Sdk\ndk\29.0", r".gradle\wrapper\dists\gradle-9", r".cache\huggingface", r".cache\huggingface\hub", r".cache\tool",
          r".nuget\packages\a\1.0", r"AppData\Local\ms-playwright\chromium-1", r"AppData\Roaming\Subtitle Edit\SpeechToText\Whisper\_models\large"]:
    assert can(H + "\\" + p) == "recycle" and C.group_of(R, H + "\\" + p) == "own", p
for p in [r".android\avd", r".android\avd\Phone.avd\sdcard.img", r".android\debug.keystore", r"AppData\Local\Android\Sdk\ndk\29.0\bin", r"AppData\Local\Android\Sdk\emulator\qemu", r".gradle\gradle.properties", r".gradle\caches\modules-2", r".cache",
          r".cache\tool\part", r".cache\huggingface\hub\blobs", r".rustup\toolchains\stable", r".vscode\extensions\a", r"AppData\Local\Packages\5319275A.WhatsAppDesktop_x\LocalState", r"AppData\Roaming\Telegram Desktop\tdata",
          r"AppData\Local\Google\DriveFS\1", r"AppData\Local\Docker\wsl", r"AppData\Local\wsl\x", r"AppData\Local\Packages\CanonicalGroupLimited.Ubuntu_x\LocalState"]:
    assert can(H + "\\" + p) is None and C.method_for(R, H + "\\" + p)[1], p

# --- free-space goal ---
def item(name, size, verdict="safe", method="folder", modified="2020/01/01", **more):
    return {"path": "C:\\" + name, "size": size, "verdict": verdict, "method": method, "can": bool(method), "gone": False, "modified": modified} | more


pool = [item("a", 16), item("b", 14), item("c", 6), item("d", 2), item("d\\inner", 2), item("old", 5, "review"), item("fresh", 9, "review", modified="2999/01/01"),
        item("mine", 90, "unknown", "recycle"), item("vm", 40, "review", None), item("win", 99, "keep", None), item("used", 50, gone=True)]


def goal(need):
    g = C.suggest(pool, need)
    assert g["total"] == sum(i["size"] for i in g["items"]) and (g["short"] == max(0, need - g["total"]))
    return [i["path"][3:] for i in g["items"]], g["short"], [i["path"][3:] for i in g["ideas"]]


assert goal(1) == (["d"], 0, []), "one small item is enough"
assert goal(15) == (["a"], 0, []) and goal(18) == (["a", "d"], 0, [])
assert goal(38) == (["a", "b", "c", "d"], 0, []), "safe items only while they are enough"
assert goal(39)[0] == ["a", "b", "c", "old"], "then old projects, dropping what is no longer needed"
assert goal(52)[0] == ["a", "b", "c", "d", "old", "fresh"], "recently used projects come last"
assert goal(60) == (["a", "b", "c", "d", "old", "fresh"], 8, ["mine", "vm"]), "own files are only ever ideas"

# --- real deletion, on throwaway files ---
box = Path(C.APP_DIR) / "data" / f"test-{os.getpid()}"
home = box / "home"


def put(path, text="x" * 1000, age_days=0):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    if age_days:
        t = time.time() - age_days * C.DAY
        os.utime(path, (t, t))
    return path


try:
    outside = put(box / "outside" / "precious.txt")

    # files in use and links survive; everything else goes
    d = home / "cache"
    put(d / "a" / "b.bin"), put(d / "c.bin")
    held = open(put(d / "held.bin"), "rb")
    subprocess.run(["cmd", "/c", "mklink", "/J", str(d / "link"), str(outside.parent)], check=True, capture_output=True)
    freed, kept = C.delete_files(str(d))
    assert (freed, kept) == (2000, 2) and sorted(os.listdir(d)) == ["held.bin", "link"]
    held.close()

    # "old" keeps anything created or changed in the last day
    t = home / "tmp"
    put(t / "new.txt"), put(t / "extracted.txt", age_days=30)
    assert C.delete_files(str(t), C.DAY) == (0, 2)
    assert C.delete_files(str(t), -5) == (2000, 0)

    # an open file blocks the whole folder and nothing is lost
    n = home / "site" / "node_modules"
    put(n / "x" / "i.js")
    ro = put(n / "x" / "readonly.js")
    os.chmod(ro, 0o444)
    subprocess.run(["cmd", "/c", "mklink", "/J", str(n / "linked"), str(outside.parent)], check=True, capture_output=True)
    deep = C.long(str(n)) + ("\\" + "d" * 60) * 5
    os.makedirs(deep)
    open(deep + "\\far.js", "w").close()
    with open(n / "x" / "i.js"):
        try:
            C.delete_folder(str(n))
            raise SystemExit("an open folder must not be deleted")
        except RuntimeError as e:
            assert "using it" in str(e)
    assert ro.exists()
    C.delete_folder(str(n))
    assert os.listdir(home / "site") == [], "read-only and very long paths must go too"
    assert outside.exists(), "links must never be followed"
    brief = open(put(home / "brief" / "f.js"), "rb")
    threading.Timer(0.4, brief.close).start()
    C.delete_folder(str(home / "brief"))  # held only for a moment, as antivirus does

    # planning, history and the final guard
    (home / "Downloads").mkdir()
    big, small = put(home / "Downloads" / "big.iso"), put(home / "Downloads" / "small.zip")
    put(home / "site" / "node_modules" / "i.js"), put(home / "site" / "package.json", "{}"), put(home / "site" / "package-lock.json", "{}")
    rules = A.Rules(str(home))
    scan = {"children": {str(home / "Downloads"): [["big.iso", 10 ** 15, 0, ""], ["small.zip", 1000, 0, ""]], str(home / "site"): [["node_modules", 1000, 1, ""]]}}
    ask = lambda *p, gone=(): C.plan(scan, rules, [str(x) for x in p], gone)
    C.APP_DIR, real = "Z:\\elsewhere", C.APP_DIR
    p = ask(big, small, home / "site" / "node_modules", home / "site" / "node_modules" / "i.js", home / "nope")
    assert [i["method"] for i in p["items"]] == ["folder", "recycle"], "recycling must come last"
    assert {s["title"] for s in p["skipped"]} == {"big.iso", "nope"}, "too big for the bin, or unknown"
    assert ask(small, gone={str(small).lower()})["items"] == []
    real_limit, C.bin_limit = C.bin_limit, lambda: 1500
    scan["children"][str(home / "Downloads")][0][1] = 1000
    p2 = ask(big, small)
    assert len(p2["items"]) == 1 and "more than" in p2["skipped"][0]["reason"], "a batch must fit in the bin together"
    C.bin_limit = real_limit
    history, progress = C.History(box / "history.jsonl"), {"results": []}
    todo = [i for i in p["items"] if i["method"] == "folder"]
    C.clean(todo + [{"path": str(outside), "title": "bad", "size": 1, "method": "folder", "kind": "folder"}], str(home), history, progress)
    assert [r["result"] for r in progress["results"]] == ["deleted", "failed"] and outside.exists()
    history.write(id="cut", path="C:\\cut", title="cut", time=0, result="interrupted")
    with open(history.file, "a") as f:
        f.write('{"id": "bro')
    assert [e["result"] for e in history.read()] == ["interrupted", "failed", "deleted"]
    C.APP_DIR = real

    # Windows erases folders with very long paths instead of recycling them
    lengthy = home / "Downloads" / "lengthy"
    far = C.long(str(lengthy)) + "\\" + "d" * 40
    os.makedirs(far)
    assert not C.too_long_for_bin(str(lengthy)) and not C.too_long_for_bin(str(small))
    open(far + "\\" + "e" * (C.BIN_PATH - len(far) + 4), "w").close()  # one character too many
    assert C.too_long_for_bin(str(lengthy))
    scan["children"][str(home / "Downloads")].append(["lengthy", 1000, 1, ""])
    C.APP_DIR = "Z:\\elsewhere"
    assert "too long" in ask(lengthy)["skipped"][0]["reason"]
    C.APP_DIR = real
    try:
        C.recycle(str(lengthy))
        raise SystemExit("must never reach Windows")
    except RuntimeError:
        assert lengthy.exists()

    # work that exists only on this laptop
    def git(repo, *args):
        subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", "-c", "core.autocrlf=false", "-C", str(repo), *args], check=True, capture_output=True)

    code = home / "code"
    a, remote = code / "a", box / "remote.git"
    put(a / "a.txt"), put(a / ".gitignore", ".env\nnode_modules\n*.log\n"), put(a / "node_modules" / "x.js"), put(a / "x.log")
    git(box, "init", "-q", "--bare", str(remote)), git(a, "init", "-q"), git(a, "add", "."), git(a, "commit", "-qm", "1")
    check = lambda p, **s: C.unsaved(str(p), {"repos": [str(a)], "projects": [{"path": str(a)}]} | s)
    assert len(check(a)) == 1 and "Never uploaded" in check(a)[0]
    git(a, "remote", "add", "origin", str(remote)), git(a, "push", "-q", "origin", "HEAD")
    assert check(a) == [], "everything is on the remote, and packages and logs don't matter"
    put(a / "b.txt"), git(a, "add", "."), git(a, "commit", "-qm", "2"), put(a / "a.txt", "changed"), git(a, "stash")
    put(a / "new file.txt"), git(a, "mv", "b.txt", "c.txt"), put(a / ".env", "KEY=1")
    assert [w.split()[:2] for w in check(a)] == [["1", "commit"], ["2", "changes"], ["1", "stash"], ["1", "item"]], check(a)
    assert check(code)[0].startswith("a: 1 commit") and check(home / "Downloads") == [] and ".env" in check(a)[-1]
    assert "only copy" in check(code / "b", projects=[{"path": str(code / "b")}])[0], "a project without Git"
    empty = code / "empty"
    empty.mkdir(), git(empty, "init", "-q")
    assert "Never uploaded" in C.only_here(str(empty))[0]
    broken = a / "inner"
    (broken / ".git").mkdir(parents=True)
    assert "couldn't read" in C.only_here(str(broken))[0], "a broken repository must not borrow its parent's answer"

    assert C.bin_limit() > 0 and C.bin_size() >= 0
    if "--commands" in sys.argv:  # each tool must clean the folder it is given
        for name in COMMANDS:
            c = home / f"cache-{name}"
            marks = {"pip": ["http-v2/a/b/c/d/e/abcdef"], "uv": ["CACHEDIR.TAG", "wheels-v5/x"], "npm": ["_cacache/x"], "go": ["00/" + "0" * 64 + "-d"], "dart": ["hosted/x"]}[name]
            for m in marks:
                put(c / m)
            C.run_command(name, str(c))
            left = [m for m in marks if (c / m).exists()]
            print(f"{name}: {'ok' if not left else 'left ' + str(left)}")
    if "--recycle" in sys.argv:
        before = C.bin_size()
        victim = put(home / "Downloads" / "freestorage-recycle-test.txt")
        assert C.recycle(str(victim)) is True
        assert not victim.exists() and C.bin_size() >= before + 1000
        entry = {"id": 1, "path": str(victim), "time": time.time() - 5, "result": "recycled"}
        assert C.where_now([entry]) == {1: "bin"}, "History must find it in the real bin"
        print("recycled ok")
finally:
    shutil.rmtree(C.long(str(box)), onexc=lambda f, p, _: (os.chmod(p, 0o666), f(p)))  # Git makes its files read-only
print("ok")
