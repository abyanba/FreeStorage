# FreeStorage

FreeStorage shows what fills your Windows drive, explains what matters and what doesn't, and helps you clean it safely. It runs on your own laptop. Nothing is removed until you choose it, review the list and confirm.

- [Getting started](#getting-started)
- [Features](#features): [Overview](#overview), [What grew](#what-grew), [Clean up](#clean-up), [Projects](#projects), [Explore](#explore), [History](#history)
- [Selecting, filtering and shortcuts](#selecting-filtering-and-shortcuts)
- [What happens when you clean](#what-happens-when-you-clean)
- [How your files are protected](#how-your-files-are-protected)
- [Limits](#limits)
- [Troubleshooting](#troubleshooting)
- [For developers](#for-developers)

## Getting started

**You need**

| | |
|---|---|
| Windows | Tested on Windows 11 |
| Python 3.12 or newer | No extra packages |
| [WizTree](https://diskanalyzer.com) | Reads the drive. Free for personal use only. Install it in its default folder. |
| Git | Optional. Used to warn you about unsaved work in projects. |

**To start**

1. Double-click `FreeStorage.pyw`. The app opens in its own maximized window, with no terminal.
2. Choose **Scan this laptop**. If Windows asks to allow WizTree, choose Yes, because it needs permission to read the whole drive.
3. Wait one to two minutes. The scan only reads; it changes nothing.

Scans are saved, so next time the app opens with your last results. To quit, close the window. If a scan or clean-up is running, it finishes in the background first.

The window uses Microsoft Edge. Without Edge, FreeStorage opens in your browser and shows a small message; choose OK there to quit.

## Features

### Overview

- **Free space:** how much of the drive is free.
- **Drive bar:** used space in eight categories: Windows, Apps, Games, Developer tools, Caches and temp, Photos and media, Documents, and Other. Click one to see its largest folders.
- **Safe to clean:** the total, with the five largest items.

### What grew

Compares your latest scan with an older one, to show where your space went.

- **Points to the cause:** it shows the app, game, folder or file that changed, not every folder above it.
- **Grew and Shrank** are listed separately. Items are marked "New", "Gone" or "You cleaned this".
- **Since:** choose which older scan to compare with.
- Changes under 50 MB are left out.

You need at least two scans. Scanning about once a week gives useful comparisons.

### Clean up

Everything FreeStorage has advice for, in four groups:

| Group | Meaning |
|---|---|
| **Safe to clean** | Apps rebuild these or no longer need them, such as caches and temporary files. |
| **Review first** | Often removable, but only you know if you still need it: games, emulators, project packages. |
| **Worth a look** | Folders over 1 GB that FreeStorage doesn't recognise. |
| **Keep** | Windows or your apps depend on these. |

Open an item to see what it is, what happens if you remove it, how to do it yourself, and when it last changed. Items marked **Do it yourself** can't be cleaned from the app, usually because Windows or another app should do it.

**Free-space goal.** Type how many GB you need, and FreeStorage finds a short list that gets you there. It uses safe items first, then things that can be rebuilt, with recently changed ones last. It never picks your own files. If the goal is out of reach, it says by how much and shows the largest things only you can decide on. After cleaning, **Find more** looks for the rest.

### Projects

Finds coding projects in your user folder and groups them by when you last worked on them: over a year ago, 6 to 12 months, 1 to 6 months, and the last month.

- **Real age:** the date is your last edit or commit, or the day the folder was created if that is later. Installs and builds don't count.
- **Clean rebuildable parts:** tick a project to remove only what can be made again. Your own files stay.
- **Recycle a whole project:** open its row to find this. Before you confirm, you are warned about anything that may exist only on this laptop:
  - projects that aren't in Git or were never uploaded
  - changes that were never committed, commits that were never pushed, and stashes
  - files Git ignores, such as `.env`

**What counts as rebuildable**

| Project type | Folders |
|---|---|
| Node, Next.js | `node_modules`, `.next` |
| Python | `venv`, `.venv`, `env` |
| PHP (Composer) | `vendor` |
| Flutter | `build`, `.dart_tool` |
| Rust | `target` |
| Unity | `Library` |

### Explore

- **Folders:** open folders one level at a time, largest first. The stacked bars show where you are and how big each level is. Each item shows its advice.
- **Largest files:** the 200 biggest files on the drive.
- **Show in File Explorer:** the button at the end of each row.

### History

Every item FreeStorage has removed or tried to remove, with its size, the date and what happened. If something wasn't removed, the reason is shown. **Open Recycle Bin** appears once something has been moved there.

## Selecting, filtering and shortcuts

- **Select all** ticks every row you can see in a list.
- **Filter** narrows a list by name or path. It is on every list except What grew.
- **Sort** Explore and Largest files by clicking Name, Size or Changed. Click again to reverse.

| Keys | Action |
|---|---|
| Shift + click | Select everything between two rows |
| Ctrl + A | Select all rows in the list |
| Esc | Clear the filter, then the selection |
| / | Go to the filter |
| Enter | Review what you selected |
| Backspace | Go up one folder in Explore |
| 1 to 6 | Switch page |
| ? | Show the shortcuts |

On Projects, Select all, Ctrl + A and shift-clicking project rows select only rebuildable parts, never whole projects.

## What happens when you clean

You always see a review first. It lists what will be deleted for good, what will move to the Recycle Bin, and what will be left alone and why.

| What | How it is removed |
|---|---|
| Temporary files | Deleted for good. Files from the last day and files in use are kept. |
| Crash dumps, graphics shader cache | Deleted for good. Files in use are kept. |
| Browser and app caches, Gradle, Cargo, VS Code installers | The folder is deleted for good. Skipped if an app is using it. |
| pip, uv, npm, Go and Dart caches | Cleaned with each tool's own command. |
| Rebuildable project folders | Deleted for good. Python environments go to the Recycle Bin, and so do `node_modules` and `vendor` if there is no lock file. |
| Your own files and whole projects | Moved to the Recycle Bin, never deleted directly. |
| Recycle Bin | Emptied for good. |

Items in the Recycle Bin still take up space until you empty it.

## How your files are protected

- **Protected places:** Windows, installed programs, app settings, hidden folders such as `.ssh`, and FreeStorage itself can't be cleaned. The only exceptions are the known caches listed above.
- **OneDrive:** your own files there can't be removed from the app, because that would delete them from the cloud and your other devices too. Rebuildable project folders in OneDrive can be cleaned.
- **Recycle Bin limits:** Windows permanently deletes things that are too big for the bin or have very long paths inside. FreeStorage refuses those, and checks that each item really reached the bin.
- **Apps in use:** a folder is skipped if a file in it is open, so it is never half deleted.
- **Links:** links to other folders are never followed.
- **Reviewed lists only:** the app removes exactly the list you confirmed, once.
- **A record first:** each item is written to History before it is touched, so even a crash leaves a trace.
- **Private:** the app is only reachable from your own laptop, and your scan results stay in the `data` folder. It sends nothing online itself.

## Limits

- Only drive C: is scanned.
- Items under 1 MB are counted but not listed. Projects under 1 MB aren't listed.
- Only projects inside your user folder are found.
- Sizes come from the last scan. Scan again after cleaning to update them.
- The unsaved-work check uses what your laptop knows. It doesn't contact GitHub.
- Reviewing many whole projects at once is slow: 50 took about 30 seconds in testing.
- FreeStorage keeps up to 12 scans, about 2 MB each: the two newest, then the last one from each earlier day.

## Troubleshooting

| Problem | What to do |
|---|---|
| "WizTree isn't installed" | Install WizTree in its default folder, then restart FreeStorage. |
| "The scan needs permission to read the drive" | Scan again and choose Yes when Windows asks. |
| "WizTree closed without finishing the scan" | Close any open WizTree window, then scan again. |
| "FreeStorage has stopped" | Double-click `FreeStorage.pyw` again. |
| "FreeStorage was restarted" | Reload the page. |
| Projects asks you to scan again | Your last scan is from an older version. Scan once more. |
| "An app is using it" | Close the app that uses the folder, then try again. |
| A path is too long for the Recycle Bin | For a project, clean its rebuildable parts, scan again, then recycle the rest. |

## For developers

Python standard library and one HTML page. There is no build step and nothing to install.

| File | What it does |
|---|---|
| `FreeStorage.pyw` | Starts the app without a terminal |
| `app.py` | Local server, app window, scanning and saved scans |
| `analyze.py` | Turns a WizTree export into categories, advice, projects and comparisons. Never changes files. |
| `clean.py` | Decides what may be cleaned, and cleans it. All code that removes your files is here. |
| `rules.py` | What FreeStorage knows about folders |
| `index.html` | The whole interface |
| `test_analyze.py`, `test_clean.py` | Checks for the logic and for cleaning |
| `data/` | Saved scans and history. Delete it to start fresh; this also erases your history. |

**Run without opening a window.** The default port is 8777; set the `PORT` environment variable to change it.

```powershell
python app.py --no-window
```

**Run the tests.** They only touch throwaway files in `data/`. `test_clean.py` needs Git.

```powershell
python test_analyze.py
```

```powershell
python test_clean.py
```

Add `--recycle` to `test_clean.py` to also send one small file to the real Recycle Bin, or `--commands` to test the pip, uv, npm, Go and Dart commands (all five must be installed).

**Add advice for a folder.** Add a line to `RULES` in `rules.py`; the format is explained at the top of that file. A rule only gives advice. To let the app clean the folder too, add the same path to `CLEAN` with a method:

| Method | What it does |
|---|---|
| `files` | Deletes what is inside, keeps files in use |
| `old` | The same, but also keeps files from the last day |
| `folder` | Deletes the whole folder |
| `recycle` | Moves it to the Recycle Bin |

Only mark a folder `safe` if you have checked that nothing is lost.
