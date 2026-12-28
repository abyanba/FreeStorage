"""What the person can change. Anything that isn't listed here can't be set, whatever the file or a request says."""
import json

OPTIONS = {  # name: (default, what it may be)
    # What happens to each kind of item when it is cleaned. See GROUPS in rules.py.
    "temp": ("delete", ("delete", "bin")),
    "caches": ("delete", ("delete", "bin")),
    "dev": ("delete", ("delete", "bin")),
    "parts": ("auto", ("auto", "bin", "delete")),  # auto: the bin, if nothing proves they can be made again
    "own": ("bin", ("bin", "delete")),
    "temp_days": (1, (1, 3, 7, 30)),  # newer temporary files are kept
    # What the lists show. Sizes are in MB.
    "old_months": (6, (3, 6, 12)),
    "apps_min": (100, (10, 50, 100, 500, 1024)),
    "copies_min": (1, (1, 10, 50, 100)),
    "grew_min": (50, (10, 50, 100, 500)),
    "look_min": (1024, (500, 1024, 5120)),
    "dates": ("day", ("day", "month")),  # how exact the dates under Changed are
    # Scans
    "auto_scan": (0, (0, 1, 7, 30)),  # scan at the start if the last one is this many days old. 0: never
    "scans": (12, (5, 12, 30, 60)),
    "theme": ("system", ("system", "light", "dark")),
}
DEFAULTS = {k: default for k, (default, _) in OPTIONS.items()}


def valid(found):
    """Whether these are settings we know, with values they may have."""
    return isinstance(found, dict) and all(k in OPTIONS and type(v) is type(DEFAULTS[k]) and v in OPTIONS[k][1] for k, v in found.items())


def load(file):
    """Saved settings. Anything missing or damaged gets its default."""
    try:
        found = json.loads(file.read_text("utf-8"))
    except (OSError, ValueError, RecursionError):
        found = None
    return DEFAULTS | ({k: v for k, v in found.items() if valid({k: v})} if isinstance(found, dict) else {})


def save(file, config):
    file.parent.mkdir(exist_ok=True)
    part = file.with_suffix(".part")
    part.write_text(json.dumps(config), "utf-8")
    part.replace(file)  # all or nothing, so a crash can't leave half a file
