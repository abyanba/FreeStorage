"""Finds large apps and games, and when each was last opened. Read-only.

Windows counts what you open from the Start menu, taskbar, desktop and File Explorer. Steam and Xbox games are looked up too.
Nothing here proves that an app is unused: one that starts by itself, or that another app opens, leaves no record.
"""
import codecs
import json
import os
import re
import struct
import winreg
from pathlib import Path

LEAST = 100 << 20  # smaller apps aren't worth listing
EXPLORER = r"Software\Microsoft\Windows\CurrentVersion\Explorer"
UNINSTALL = r"Software\Microsoft\Windows\CurrentVersion\Uninstall"
SETTINGS = "Settings, Apps, Installed apps."


def env(name):
    return os.environ.get(name, "?")


# Windows writes these instead of the folder itself.
KNOWN_FOLDERS = {
    "{6D809377-6AF0-444B-8957-A3773F02200E}": env("ProgramW6432"),
    "{7C5A40EF-A0FB-4BFC-874A-C0F2E0B9FA8E}": env("ProgramFiles(x86)"),
    "{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}": env("SystemRoot") + r"\System32",
    "{D65231B0-B2F1-4857-A4CE-A8E7C6EA7D27}": env("SystemRoot") + r"\SysWOW64",
    "{F38BF404-1D43-42F2-9305-67DE0B28FC23}": env("SystemRoot"),
    "{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}": env("APPDATA") + r"\Microsoft\Windows\Start Menu\Programs",
    "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}": env("ProgramData") + r"\Microsoft\Windows\Start Menu\Programs",
    "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}": env("APPDATA") + r"\Microsoft\Internet Explorer\Quick Launch\User Pinned",
}
SHORTCUTS = [KNOWN_FOLDERS[k] for k in ("{A77F5D77-2E2B-44C3-A6A2-ABA601054A51}", "{0139D44E-6AFE-49F2-8690-3DAFCAE6FFB8}", "{9E3995AB-1F9C-4F13-B827-48B24B6C7174}")]


def subkeys(root, path):
    """(name, open key) for each key below path that can be read."""
    try:
        with winreg.OpenKey(root, path) as key:
            for i in range(winreg.QueryInfoKey(key)[0]):
                try:
                    name = winreg.EnumKey(key, i)
                    with winreg.OpenKey(key, name) as sub:
                        yield name, sub
                except OSError:
                    continue
    except OSError:
        return


def values(key):
    out = {}
    for i in range(winreg.QueryInfoKey(key)[1]):
        name, data, _ = winreg.EnumValue(key, i)
        out[name] = data
    return out


def last_run(data):
    """When, from one of Windows' launch counters, or 0."""
    if not isinstance(data, bytes) or len(data) < 68:
        return 0
    return max(0, struct.unpack_from("<Q", data, 60)[0] / 1e7 - 11644473600)


def launches():
    """{program path, shortcut path or app id, in lower case: when it was last opened, or 0}."""
    out = {}
    for group, _ in subkeys(winreg.HKEY_CURRENT_USER, EXPLORER + r"\UserAssist"):
        try:
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, rf"{EXPLORER}\UserAssist\{group}\Count") as key:
                for name, data in values(key).items():
                    name = codecs.decode(name, "rot13")
                    if name[:1] == "{" and name[:38].upper() in KNOWN_FOLDERS:
                        name = KNOWN_FOLDERS[name[:38].upper()] + name[38:]
                    if not name.startswith("UEME_"):  # Windows' own totals
                        out[name.lower()] = last_run(data)
        except OSError:
            continue
    return out


def tracking_off():
    """Whether Windows was told not to record which apps are opened."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, EXPLORER + r"\Advanced") as key:
            return winreg.QueryValueEx(key, "Start_TrackProgs")[0] == 0
    except OSError:
        return False


def shortcut_target(raw):
    """The program a .lnk file opens, or None."""
    try:
        if raw[:4] != b"L\0\0\0":
            return None
        flags, at = struct.unpack_from("<I", raw, 20)[0], 76
        if flags & 1:
            at += 2 + struct.unpack_from("<H", raw, at)[0]
        if not flags & 2 or not struct.unpack_from("<I", raw, at + 8)[0] & 1:
            return None
        if struct.unpack_from("<I", raw, at + 4)[0] >= 36:
            text = raw[at + struct.unpack_from("<I", raw, at + 28)[0]:].decode("utf-16-le", "replace")
        else:
            text = raw[at + struct.unpack_from("<I", raw, at + 16)[0]:].decode("mbcs", "replace")
        return text.split("\0")[0] or None
    except struct.error:
        return None


def shortcuts():
    """[(path, target, contents)] of the Start menu and taskbar."""
    out = []
    for folder in SHORTCUTS:
        for d, _, names in os.walk(folder):
            for n in names:
                if n.lower().endswith(".lnk"):
                    try:
                        raw = Path(d, n).read_bytes()
                    except OSError:
                        continue
                    if target := shortcut_target(raw):
                        out.append((os.path.join(d, n).lower(), target.lower(), raw))
    return out


def opened(ran, links):
    """{program path in lower case: when it was last opened, or 0}, with shortcuts and app ids turned into programs."""
    out = {name: when for name, when in ran.items() if name[1:3] == ":\\" and not name.endswith(".lnk")}
    ids = [(name, when) for name, when in ran.items() if when and name[1:3] != ":\\"]
    for path, target, raw in links:
        when, low = ran.get(path, 0), raw.lower()
        for name, t in ids:  # a shortcut stores its app id as: type 31, length with the ending, text
            if t > when and b"\x1f\0\0\0" + struct.pack("<I", len(name) + 1) + name.encode("utf-16-le") + b"\0\0" in low:
                when = t
        out[target] = max(out.get(target, 0), when)
    return out


def text_of(path):
    try:
        return Path(path).read_text("utf-8", errors="replace")
    except OSError:
        return ""


def installed():
    """[(name, folder, last opened if the launcher knows, app id if known, is a game, how to remove it)]."""
    out = []
    for root, path in ((winreg.HKEY_LOCAL_MACHINE, UNINSTALL), (winreg.HKEY_LOCAL_MACHINE, UNINSTALL.replace("Software", r"Software\WOW6432Node")), (winreg.HKEY_CURRENT_USER, UNINSTALL)):
        for key_name, key in subkeys(root, path):
            try:
                v = values(key)
            except OSError:
                continue
            name, folder, shown = (v.get(k) if isinstance(v.get(k), str) else "" for k in ("DisplayName", "InstallLocation", "DisplayIcon"))
            if not name or v.get("SystemComponent") == 1 or v.get("ParentKeyName") or key_name.startswith("Steam App"):
                continue
            shown = re.sub(r",-?\d+$", "", shown).strip('" ')
            if not folder.strip('" ') and shown.lower().endswith(".exe") and "\\package cache\\" not in shown.lower():
                folder = os.path.dirname(shown)
            out.append((name, folder, 0, None, False, SETTINGS))
    steam = set()
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam") as key:
            steam.add(os.path.normpath(winreg.QueryValueEx(key, "SteamPath")[0]))
    except OSError:
        pass
    for base in list(steam):
        steam |= {os.path.normpath(p.replace("\\\\", "\\")) for p in re.findall(r'"path"\s+"([^"]+)"', text_of(base + r"\steamapps\libraryfolders.vdf"))}
    for base in {p.lower(): p for p in steam}.values():
        for file in Path(base, "steamapps").glob("appmanifest_*.acf"):
            v = dict(re.findall(r'"(name|installdir|LastPlayed)"\s+"([^"]*)"', text_of(file)))
            if v.get("name") and v.get("installdir") and "Redistributables" not in v["name"]:
                played = v.get("LastPlayed", "")
                out.append((v["name"], rf"{base}\steamapps\common\{v['installdir']}", int(played) if re.fullmatch(r"\d{1,11}", played, re.A) else 0, None, True, "In Steam, right-click the game, Manage, Uninstall."))
    for file in Path(env("ProgramData"), r"Epic\EpicGamesLauncher\Data\Manifests").glob("*.item"):
        try:
            v = json.loads(text_of(file))
            out.append((str(v["DisplayName"]), str(v["InstallLocation"]), 0, None, True, "In the Epic Games Launcher, Library, then the menu next to the game, Uninstall."))
        except (ValueError, KeyError, TypeError, RecursionError):
            continue
    for config in Path("C:\\XboxGames").glob(r"*\Content\MicrosoftGame.config"):
        found = re.search(r'<Identity\s[^>]*?Name="([^"]+)"', text_of(config))
        out.append((config.parent.parent.name, str(config.parent.parent), 0, found and found[1].lower(), True, SETTINGS))
    return out


def listing(scan, home, found=None, ran=None, links=None, least=LEAST):
    """Apps and games of `least` bytes or more, largest first. `found`, `ran` and `links` are only given by tests."""
    ran = launches() if ran is None else ran
    links = shortcuts() if links is None else links
    programs = opened(ran, links)
    sizes = {}  # folder in lower case: (as the scan spells it, bytes)
    for parent, items in scan["children"].items():
        for name, size, files, _ in items:
            if files and size >= least:
                sizes[f"{parent}\\{name}".lower()] = (f"{parent}\\{name}", size)
    low = home.lower()
    broad = {"c:", "c:\\users", low, *(low + p for p in (r"\appdata", r"\appdata\local", r"\appdata\roaming", r"\appdata\local\programs")),
             "c:\\program files", "c:\\program files (x86)", "c:\\programdata", "c:\\windows"}
    out = {}
    rows = list(installed() if found is None else found)
    # Games that were only copied to the laptop have no uninstaller, but the scan recognises them.
    rows += [(a["title"], a["path"], 0, None, True, None) for a in scan["advice"] if a["verdict"] == "unknown" and a["category"] == "games" and "\\appdata\\" not in a["path"].lower()]
    for name, folder, when, app_id, game, how in rows:
        path = os.path.normpath(folder.strip('" ')).lower() if folder.strip('" ') and "\0" not in folder else ""
        if path not in sizes or path in broad or path.startswith("c:\\windows\\"):
            continue
        leaf = path.rpartition("\\")[2]
        if path in out and (leaf not in name.lower() or leaf in out[path]["name"].lower()):
            continue  # listed twice: keep the name that fits the folder
        inside = [t for p, t in programs.items() if p.startswith(path + "\\")]
        if app_id:
            inside += [t for n, t in ran.items() if n.startswith(app_id + "_")]
        if not inside and not game:
            continue  # nothing a person opens: a driver, or a part of another app
        out[path] = {"name": name, "path": sizes[path][0], "size": sizes[path][1], "used": int(max([when, *inside])), "game": game, "how": how}
    # A launcher holds its games: it counts as opened when they are, but their space is theirs.
    for path in sorted(out, key=len, reverse=True):
        above = max((p for p in out if path.startswith(p + "\\")), key=len, default=None)
        if above:
            out[above]["used"] = max(out[above]["used"], out[path]["used"])
            out[above]["size"] -= sizes[path][1]
    until = max(ran.values(), default=0) if tracking_off() else None
    return {"items": sorted((i for i in out.values() if i["size"] >= least), key=lambda i: -i["size"]), "until": until}
