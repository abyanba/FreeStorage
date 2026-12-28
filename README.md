# FreeStorage

FreeStorage shows what fills your Windows drive, explains what matters and what doesn't, and helps you clean it safely. It runs on your own laptop. Nothing is removed until you choose it, review the list and confirm.

- [Getting started](#getting-started)
- [Features](#features): [Overview](#overview), [What grew](#what-grew), [Clean up](#clean-up), [Projects](#projects), [Apps](#apps), [Duplicates](#duplicates), [Explore](#explore), [History](#history), [Settings](#settings)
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

1. On GitHub, choose **Code**, then **Download ZIP**, and extract it to a folder you will keep. Or clone it with Git.
2. Double-click `FreeStorage.pyw`. The app opens in its own maximized window, with no terminal.
3. Choose **Scan this laptop**. If Windows asks to allow WizTree, choose Yes, because it needs permission to read the whole drive.
4. Wait one to two minutes. The scan only reads; it changes nothing. The menu appears when it is done. Until then you can play Stack, Snake, Bricks or Mines. A game pauses when you switch to another window, and closes when the scan is done. Your best scores are kept.

The sidebar has every page, with the scan button, Shortcuts and Settings at the bottom. In a narrow window it shows icons only.

Scans are saved, so next time the app opens with your last results. The button at the bottom left shows when the last scan was; click it to scan again. To quit, close the window. If a scan or clean-up is running, it finishes in the background first.

The window uses Microsoft Edge. Without Edge, FreeStorage opens in your browser and shows a small message; choose OK there to quit.

## Features

Files and folders are always shown by their real names, such as `Temp`. The line below says what they are and where, such as "Temporary files". Apps are shown by the name Windows gives them.

### Overview

- **Free space:** how much of the drive is free.
- **Drive bar:** used space in eight categories: Windows, Apps, Games, Developer tools, Caches and temp, Photos and media, Documents, and Other. Click one to see its largest folders and files.
  - **Two sizes:** a folder can hold more than one category. "5.3 GB of 18.6 GB" means that 5.3 GB of the folder counts here, and the whole folder is 18.6 GB.
  - **Very large folders** are split into the folders inside them. Files directly in such a folder get a row of their own: the file's name if it is really one file, or else "Loose files".
- **Safe to clean:** the total, with the five largest items.

### What grew

Compares your latest scan with an older one, to show where your space went.

- **Points to the cause:** it shows the app, game, folder or file that changed, not every folder above it.
- **Grew and Shrank** are listed separately. Items are marked "New", "Gone" or "You cleaned this".
- **Since:** choose which older scan to compare with.
- Changes under 50 MB are left out. You can change this in [Settings](#settings).

Some things grow without you doing anything. Windows restore points, for example, keep old versions of files that change, so they grow even when no new one is made. Point at such an item to see why.

You need at least two scans. Scanning about once a week gives useful comparisons.

### Clean up

Everything FreeStorage has advice for, in four groups:

| Group | Meaning |
|---|---|
| **Safe to clean** | Apps rebuild these or no longer need them, such as caches and temporary files. |
| **Review first** | Often removable, but only you know if you still need it: games, emulators, project packages. |
| **Worth a look** | Folders over 1 GB that FreeStorage doesn't recognise. |
| **Keep** | Windows or your apps depend on these. |

Open an item to see what it is, what happens if you remove it, and when it last changed. Items marked **Do it yourself** can't be cleaned from the app, usually because Windows or another app should do it. They show the steps instead.

**Free-space goal.** Type how many GB you need and choose **Suggest**. FreeStorage finds a short list that gets you there. It uses safe items first, then things that can be rebuilt, with recently changed ones last. It never picks your own files. Click a row to open it in Explore, or to list its places if it has more than one. If the goal is out of reach, it says by how much and shows the largest things only you can decide on. After cleaning, **Find more** looks for the rest. **Clear** starts over.

**Never suggest.** Open an item and choose **Never suggest this** to hide it. FreeStorage then stops suggesting it on every page, and won't remove it or any folder that holds it. The item itself stays where it is. To undo this, open the **Never suggest** group and choose **Suggest again**. Projects, Apps and Duplicates have the button too. In Explore, Largest files and What grew it is the crossed-out eye on each row, and the open eye takes the item off the list again.

### Projects

Finds coding projects in your user folder and groups them by when you last worked on them: over a year ago, 6 to 12 months, 1 to 6 months, and the last month.

- **Real age:** the date is your last edit or commit, or the day the folder was created if that is later. Installs and builds don't count.
- **Clean rebuildable parts:** tick a project to remove everything that can be made again, or open its row to tick single folders. Your own files stay.
- **Remove the whole project:** open its row to find this. It includes the folders above it, so their boxes are locked. Before you confirm, you are warned about anything that may exist only on this laptop:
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

### Apps

Lists apps and games of 100 MB or more (you can change this in [Settings](#settings)) by when you last opened them, so you can spot the ones you no longer use.

- **Where the dates come from:** Windows' own record of what you open, and Steam for its games.
- **No record** doesn't mean unused. Windows misses apps that start by themselves, or that another app or a launcher opens. Check before you uninstall.
- **To remove an app,** open its row for the steps. **Open Installed apps** takes you to the right page in Windows. Games without an uninstaller can be moved to the Recycle Bin.
- **If Windows isn't recording app launches,** the page says so and shows the date of the last record. Apps you opened after that can look unused.
- **Two sizes:** a launcher such as Steam shows its own size first, without the games listed separately, and then its whole folder.
- Microsoft Store apps aren't listed, except Xbox games.

### Duplicates

Finds files with identical contents, even when their names differ, and shows how much space the extra copies take.

- **Suggests which copy to keep:** it prefers the original name, outside Downloads, Desktop and archive or backup folders, then the oldest. Open a row to choose another.
- **Extra copies go to the Recycle Bin**, after the usual review, unless you chose otherwise in [Settings](#settings). You are warned if you picked the last copy.
- **Left out:** coding projects, games, programs, app data and synced folders, because they need their own copies or keep them in sync. Files under 1 MB are also left out, or under the size you choose in Settings.
- **Check before removing:** if an app or script opens a file from a certain folder, keep that copy.

It uses your latest scan, so scan again first if you have added files. Results are saved until you compare again.

### Explore

- **Folders:** open folders one level at a time, largest first. The stacked bars show where you are and how big each level is. Each item shows its advice.
- **Largest files:** the 200 biggest files on the drive.
- **Show in File Explorer:** the button at the end of each row.
- **Tick single items:** your own files, and anything inside temporary files, crash dumps, and browser, app and graphics caches. In some "Review first" folders too: Android emulators and SDK versions, Gradle versions, tool downloads in `.cache` (Hugging Face models only all at once), .NET packages, Playwright browsers and Subtitle Edit models. Those go to the Recycle Bin, like your own files.
- **A lock instead of a box** means the item can't be cleaned from here. Point at it to see why. Package caches and project parts such as `node_modules` can only be cleaned whole, because removing some of it could break the rest. Chats, sign-ins, Google Drive, Docker and Linux are locked because they can hold data that exists nowhere else. Games are uninstalled from their launcher.

### History

Every item FreeStorage has removed or tried to remove, with its size, the date and what happened. If something wasn't removed, the reason is shown.

Items you moved to the Recycle Bin also show where they are now:

| Shown as | Meaning |
|---|---|
| In Recycle Bin | You can still restore it. **Open Recycle Bin** takes you there. |
| Back in its place | It is in its old place again. |
| No longer in the bin | The bin was emptied, or it was moved somewhere else. |

### Settings

Open it at the bottom of the sidebar. Changes are saved right away, and **Reset to defaults** undoes them all.

**When you clean** decides what happens to each kind of item. **Everything** sets all five at once.

| Setting | Default | Can also be |
|---|---|---|
| Temporary files | Delete for good | Recycle Bin |
| App and browser caches | Delete for good | Recycle Bin |
| Package caches (pip, uv, npm, Go, Dart, Gradle, Cargo) | Delete for good | Recycle Bin |
| Project parts that can be rebuilt | Recommended: deleted, or the bin if nothing shows they would come back the same | Recycle Bin, Delete for good |
| Your own files, extra copies, whole projects, games without an uninstaller | Recycle Bin | Delete for good. FreeStorage asks you to confirm this choice. |

The Recycle Bin itself can only be emptied. The review and the [protections](#how-your-files-are-protected) stay on whatever you choose.

| Other settings | Default | Choices |
|---|---|---|
| Keep new temporary files | From the last day | 1, 3, 7 or 30 days |
| Call projects and apps old after | 6 months | 3, 6 or 12 months |
| Smallest app to list | 100 MB | 10 MB to 1 GB |
| Smallest file to compare in Duplicates | 1 MB | 1 to 100 MB |
| Smallest change to show in What grew | 50 MB | 10 to 500 MB |
| Smallest folder for Worth a look | 1 GB | 500 MB, 1 GB or 5 GB, from your next scan |
| Dates under Changed | Full date | Full date or month only |
| Scan when FreeStorage opens | Never | If the last scan is over 1, 7 or 30 days old |
| Scans to keep | 12 | 5, 12, 30 or 60 |
| Colors | Same as Windows | Light or Dark |

## Selecting, filtering and shortcuts

- **Select all** ticks every row you can see in a list.
- **Expand all** opens every row in a list that has details, and **Collapse all** closes them.
- **Filter** narrows a list by name or path. It is on every list except What grew.
- **Sort** Explore and Largest files by clicking Name, Size or Changed. Click again to reverse.
- **Shortened names:** point at a name or path that ends in "…" to see all of it.

| Keys | Action |
|---|---|
| Shift + click | Select everything between two rows |
| Ctrl + A | Select all rows in the list |
| Esc | Clear the filter, then the selection |
| / | Go to the filter |
| Enter | Review what you selected |
| Backspace | Go up one folder in Explore |
| 1 to 9 | Switch page |
| ? | Show the shortcuts. **Shortcuts** in the sidebar does the same. |

On Projects, Select all, Ctrl + A and shift-clicking project rows select only rebuildable parts, never whole projects.

## What happens when you clean

You always see a review first. It lists what will be deleted for good, what will move to the Recycle Bin, and what will be left alone and why. To cancel, click outside it or press Esc.

This is what happens unless you change it in [Settings](#settings):

| What | How it is removed |
|---|---|
| Temporary files | Deleted for good. Files from the last day and files in use are kept. |
| Crash dumps, graphics shader cache | Deleted for good. Files in use are kept. |
| Browser and app caches, Gradle, Cargo, VS Code installers | The folder is deleted for good. Skipped if an app is using it. |
| pip, uv, npm, Go and Dart caches | Cleaned with each tool's own command. |
| Rebuildable project folders | Deleted for good. Python environments go to the Recycle Bin, and so do `node_modules` and `vendor` if there is no lock file. |
| Your own files and whole projects | Moved to the Recycle Bin. |
| Recycle Bin | Emptied for good. |

If you tick single items inside temporary files or a cache, the same rules apply to just those items.

Items in the Recycle Bin still take up space until you empty it.

If you send temporary files, crash dumps or the graphics shader cache to the bin, their folder stays, because apps need it. What was inside goes to the bin as one folder with a name like `Temp.freestorage-1a2b3c`, shown in History. If the bin refuses it, everything is put back.

## How your files are protected

- **Protected places:** Windows, installed programs, app settings, hidden folders such as `.ssh`, and FreeStorage itself can't be cleaned. The only exceptions are the known caches listed above and the "Review first" items listed under [Explore](#explore).
- **Synced folders:** your own files in OneDrive, Dropbox, Google Drive, iCloud or Nextcloud can't be removed from the app, because that would delete them from the cloud and your other devices too. Rebuildable project folders there can be cleaned. Dropbox and the others are recognised by their usual folder names.
- **Recycle Bin limits:** Windows permanently deletes things that are too big for the bin or have very long paths inside. FreeStorage refuses those, and checks that each item really reached the bin.
- **Apps in use:** a folder is skipped if a file in it is open, so it is never half deleted.
- **Links:** links to other folders are never followed.
- **Reviewed lists only:** the app removes exactly the list you confirmed, once. Each item is checked again just before it is removed, and left alone if it changed in a way that matters. Changing a setting cancels a list you already reviewed.
- **Your own keep list:** anything you marked **Never suggest this** is refused, even if you select it or a folder that holds it.
- **A record first:** each item is written to History before it is touched, so even a crash leaves a trace.
- **Downloaded projects:** a project's Git settings can make Git start other programs. FreeStorage only asks Git about projects whose settings can't do that, and tells you when it didn't check one.
- **Private:** the page only opens with a key that is stored in `data` and readable only by your Windows account, so websites and other accounts on the laptop can't use it. Your scan results stay in `data`. FreeStorage sends nothing online itself.

## Limits

- Only drive C: is scanned.
- Items under 1 MB are counted but not listed. Projects under 1 MB aren't listed.
- Only projects inside your user folder are found.
- Dates on the Apps page are only as good as the records Windows and Steam keep.
- Sizes come from the last scan. Scan again after cleaning to update them.
- The unsaved-work check uses what your laptop knows. It doesn't contact GitHub.
- Reviewing many whole projects at once is slow: 50 took about 30 seconds in testing.
- FreeStorage keeps up to 12 scans unless you change it in Settings, about 2 MB each: the two newest, then the last one from each earlier day.

## Troubleshooting

| Problem | What to do |
|---|---|
| "WizTree isn't installed" | Install WizTree in its default folder, then restart FreeStorage. |
| "The scan needs permission to read the drive" | Scan again and choose Yes when Windows asks. |
| "WizTree closed without finishing the scan" | Close any open WizTree window, then scan again. |
| "FreeStorage isn't answering" | Wait a moment. If it stays, close the window and double-click `FreeStorage.pyw` again. |
| "This window is out of date" or "To open FreeStorage, double-click FreeStorage.pyw" | Close it and double-click `FreeStorage.pyw`. The address only works with its key. |
| "Another program uses port 8777" | Restart your laptop and try again. |
| "It changed after you reviewed it" | Review the item again. |
| "Your new scan is ready to use, but it couldn't be saved" | The drive is full. Free up space, then scan again to keep the scan. |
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
| `duplicates.py` | Finds identical files. Never changes files. |
| `apps.py` | Finds large apps and when they were last opened. Never changes anything. |
| `clean.py` | Decides what may be cleaned, and cleans it. All code that removes your files is here. |
| `rules.py` | What FreeStorage knows about folders |
| `settings.py` | Every setting, its default and the values it may have |
| `index.html` | The whole interface |
| `test_analyze.py`, `test_clean.py`, `test_duplicates.py` | Checks for the logic, cleaning and duplicates |
| `test_properties.py` | Rules that must always hold, tried on many random cases |
| `data/` | Saved scans, duplicates, history, your Never suggest list, your settings and the key that opens the page. Delete it to start fresh; this also erases your history, that list and your settings. |

**Run without opening a window.** The default port is 8777; set the `PORT` environment variable to change it. Open the address it prints.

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

```powershell
python test_duplicates.py
```

```powershell
python test_properties.py
```

`test_properties.py` covers every bug and security problem found so far. It takes about a minute and prints a seed; add `--seed` and that number to repeat a failure, or a rule's name to run only that one. Keep the project outside `AppData`, where FreeStorage never deletes project folders. The page is tested in Microsoft Edge, and skipped without it. One of these rules opens every page and dialog at several window sizes and looks for text that overlaps or is cut off.

Add `--recycle` to `test_clean.py` to also send one small file to the real Recycle Bin, or `--commands` to test the pip, uv, npm, Go and Dart commands (all five must be installed).

**States the app moves through.** Most of the bugs came from steps happening in an unexpected order, so check these when you change something:

| What | States |
|---|---|
| App | Idle, then reading and sorting, comparing, or cleaning, then idle. Only one at a time. |
| Reviewed list | Reviewed, then used once. A newer review, a newer scan, or a change to the Never suggest list or the settings cancels it. |
| History entry | Interrupted, then recycled, deleted, kept or failed. After a crash it stays interrupted. |
| Item on screen | Present, then gone, then present again if a new scan finds it. |
| Duplicate search | Running, then finished or asked to stop, then stopped |
| Window | Opening, open, then missing three times in a row. The app then waits for its work and quits. |
| Port | Free, used by FreeStorage, or used by another program |
| Page | Which page was opened last, whether it is waiting for work, which dialog is open, what is selected |
| Saved scan | Unfinished (`.part`), saved, then removed when it is old. A damaged one is skipped. |
| Folder being deleted | Renamed, then gone. If a file in it is in use, it isn't touched. |
| Item being recycled | Sent, then found in the bin or reported as deleted for good. Later: in the bin, back in its place, or gone from the bin. |
| Folder emptied into the bin | Files moved to a folder beside it, then that folder is in the bin, or everything is put back. If FreeStorage stops halfway, History says where the files are. |
| Folder rules | Remembered for one scan, but worked out again for each review and each removal |

**Add a setting.** Add it to `OPTIONS` in `settings.py` with its default and allowed values, and to `SETTINGS` in `index.html` with its name and text. Anything else is refused.

**Add advice for a folder.** Add a line to `RULES` in `rules.py`; the format is explained at the top of that file. A rule only gives advice. To let the app clean the folder too, add the same path to `CLEAN` with a method. It is used unless the person chose otherwise for that group (`GROUPS`, below `CLEAN`) in Settings:

| Method | What it does |
|---|---|
| `files` | Deletes what is inside, keeps files in use |
| `old` | The same, but also keeps new files (from the last day by default) |
| `folder` | Deletes the whole folder |
| `recycle` | Moves it to the Recycle Bin |

Only mark a folder `safe` if you have checked that nothing is lost.

**Let people choose single items in a "Review first" folder.** Add the items to `PICKS` in `rules.py`. Only do this for items that work on their own and hold nothing that exists nowhere else.
