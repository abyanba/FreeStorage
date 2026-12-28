"""What FreeStorage knows about folders. Edit freely; the nearest matching rule wins.

Each rule: (path, title, verdict, category, what it is, what happens if removed, how to clean, needs)
  path      %VARS% expand, * matches within one folder name. A path starting with ** matches that
            folder name inside project folders only (never inside AppData, dot-folders or app folders).
  verdict   safe | review | keep
  category  windows | apps | games | dev | cache | media | docs | other, or None to decide per file
  needs     optional: only match if this path (relative to the folder) exists

Anything without a rule is shown as "not recognised". Never add a "safe" rule you have not checked.
"""

REDOWNLOAD = "Nothing breaks. Files download again when needed, so the next install is slower."
CLOSE_APP = "Close the app first, then empty this folder."

RULES = [
    # --- Safe ---
    (r"C:\$Recycle.Bin", "Recycle Bin", "safe", "cache", "Files you already deleted. They still use space until the bin is emptied.",
     "You can't restore these files anymore, so take a quick look first.", "Right-click the Recycle Bin on the desktop and choose Empty Recycle Bin."),
    (r"%LOCALAPPDATA%\Temp", "Temporary files", "safe", "cache", "Scratch files left behind by apps and installers.",
     "Nothing breaks.", "Settings, System, Storage, Temporary files."),
    (r"C:\Windows\Temp", "Windows temporary files", "safe", "cache", "Scratch files used by Windows and installers.",
     "Nothing breaks.", "Settings, System, Storage, Temporary files."),
    (r"C:\Windows\SoftwareDistribution\Download", "Windows Update downloads", "safe", "cache", "Update files that Windows has downloaded.",
     "Windows downloads them again if it still needs them.", "Settings, System, Storage, Temporary files."),
    (r"%LOCALAPPDATA%\CrashDumps", "Crash dumps", "safe", "cache", "Memory snapshots saved when an app crashed.",
     "Nothing breaks. You only need them to debug a crash.", "Empty this folder."),
    (r"C:\Windows\Minidump", "Windows crash dumps", "safe", "cache", "Small snapshots saved after a blue screen.",
     "Nothing breaks. You only need them to debug a crash.", "Settings, System, Storage, Temporary files."),
    (r"%LOCALAPPDATA%\pip\cache", "pip cache", "safe", "cache", "Python packages kept to speed up installs.", REDOWNLOAD, "Run: pip cache purge"),
    (r"%LOCALAPPDATA%\uv\cache", "uv cache", "safe", "cache", "Python packages kept to speed up installs.", REDOWNLOAD, "Run: uv cache clean"),
    (r"%LOCALAPPDATA%\npm-cache", "npm cache", "safe", "cache", "Node packages kept to speed up installs.", REDOWNLOAD, "Run: npm cache clean --force"),
    (r"%LOCALAPPDATA%\Yarn\Cache", "Yarn cache", "safe", "cache", "Node packages kept to speed up installs.", REDOWNLOAD, "Run: yarn cache clean"),
    (r"%LOCALAPPDATA%\go-build", "Go build cache", "safe", "cache", "Compiled Go code kept to speed up builds.", "Nothing breaks. The next build is slower.", "Run: go clean -cache"),
    (r"%LOCALAPPDATA%\Pub\Cache", "Dart and Flutter packages", "safe", "cache", "Packages your Flutter projects have downloaded.", "Run flutter pub get in a project before you build it again.", "Run: dart pub cache clean"),
    (r"%USERPROFILE%\.gradle\caches", "Gradle cache", "safe", "cache", "Libraries and build output from Android and Java projects.", REDOWNLOAD, "Close Android Studio, then delete this folder."),
    (r"%USERPROFILE%\.cargo\registry", "Cargo packages", "safe", "cache", "Rust packages your projects have downloaded.", REDOWNLOAD, "Delete this folder. Cargo creates it again."),
    (r"%LOCALAPPDATA%\NVIDIA\DXCache", "Graphics shader cache", "safe", "cache", "Prepared graphics code for games and apps.", "Games may stutter briefly while it rebuilds.", "Settings, System, Storage, Temporary files."),
    (r"%LOCALAPPDATA%\AMD\DxCache", "Graphics shader cache", "safe", "cache", "Prepared graphics code for games and apps.", "Games may stutter briefly while it rebuilds.", "Settings, System, Storage, Temporary files."),
    (r"%LOCALAPPDATA%\D3DSCache", "Graphics shader cache", "safe", "cache", "Prepared graphics code for games and apps.", "Games may stutter briefly while it rebuilds.", "Settings, System, Storage, Temporary files."),
    *[(rf"%LOCALAPPDATA%\{b}\User Data\*\{c}", f"{n} cache", "safe", "cache", "Copies of web pages and images.",
       "You stay signed in. Sites load slower the first time.", f"In {n}, clear browsing data and tick only cached images and files.")
      for b, n in ((r"Google\Chrome", "Chrome"), (r"Microsoft\Edge", "Edge"), (r"BraveSoftware\Brave-Browser", "Brave")) for c in ("Cache", "Code Cache", "GPUCache")],
    *[(rf"%APPDATA%\*\{c}", "App cache", "safe", "cache", "Web content cached by a desktop app.", "You stay signed in. The app rebuilds it.", CLOSE_APP, r"..\Code Cache")
      for c in ("Cache", "Code Cache", "GPUCache")],

    (r"%APPDATA%\Code\CachedExtensionVSIXs", "VS Code extension installers", "safe", "cache", "Install files for extensions you already have.", "Nothing breaks. Your extensions stay installed.", CLOSE_APP),

    # --- Review ---
    (r"C:\hiberfil.sys", "Hibernation file", "review", "windows", "Stores your session when the laptop hibernates or uses fast startup.",
     "Hibernate and fast startup stop working. Sleep still works.", "In an administrator terminal, run: powercfg /h off"),
    (r"C:\Windows.old", "Previous Windows version", "review", "windows", "Your old Windows, kept so you can roll back an upgrade.",
     "You can no longer go back to the earlier version.", "Settings, System, Storage, Temporary files."),
    (r"C:\System Volume Information", "Restore points", "review", "windows", "Snapshots Windows makes by itself, for example before updates. They keep old versions of files that change, so they grow without a new one being made. At their size limit, Windows removes the oldest.",
     "You lose the option to roll back to those dates.", "Search Windows for Create a restore point, then Configure."),
    (r"C:\Drivers", "Driver installers", "review", "windows", "Installer files left by the laptop maker or driver tools.",
     "Installed drivers keep working. You may need to download an installer again.", "Check for anything you put here yourself, then delete it."),
    (r"C:\AMD", "AMD driver installers", "review", "windows", "Unpacked files from AMD driver installs.", "Installed drivers keep working.", "Delete this folder."),
    (r"%USERPROFILE%\.android\avd", "Android emulators", "review", "dev", "Virtual phones created in Android Studio, with their apps and data.",
     "Deleted emulators and their data are gone. You can create new ones.", "Android Studio, Device Manager, then delete the ones you don't use."),
    (r"%LOCALAPPDATA%\Android\Sdk", "Android SDK", "review", "dev", "Tools and system images for building Android apps.",
     "Android builds stop until you download the parts again.", "Android Studio, SDK Manager, then untick old versions."),
    (r"%USERPROFILE%\.gradle", "Gradle", "review", "dev", "Build tool files for Android and Java projects.", "Builds download it again.", "Delete the caches folder inside it first."),
    (r"%USERPROFILE%\.cache\huggingface", "Hugging Face models", "review", "dev", "AI models and datasets you have downloaded.", "They download again when a script needs them, which can take a while.", "Run: hf cache rm, or delete the models you don't use."),
    (r"%USERPROFILE%\.cache", "Tool downloads", "review", "dev", "Downloads kept by command line tools.", "Most tools download them again.", "Look inside and delete the tools you no longer use."),
    (r"%USERPROFILE%\.nuget\packages", ".NET packages", "review", "dev", "Packages your .NET projects have downloaded.", REDOWNLOAD, "Run: dotnet nuget locals all --clear"),
    (r"%USERPROFILE%\.rustup", "Rust toolchains", "review", "dev", "Installed versions of the Rust compiler.", "Rust stops working for the versions you remove.", "Run: rustup toolchain list, then uninstall old ones."),
    (r"%LOCALAPPDATA%\ms-playwright", "Playwright browsers", "review", "dev", "Browsers used for automated testing.", "Tests need them downloaded again.", "Run: npx playwright uninstall --all"),
    (r"%LOCALAPPDATA%\Docker", "Docker data", "review", "dev", "Container images and volumes.", "Volumes can hold databases you need.", "Run: docker system df, then docker system prune."),
    (r"%LOCALAPPDATA%\wsl", "Linux (WSL) disks", "review", "dev", "The whole Linux system you run inside Windows, with its files.", "Everything stored in that Linux system is lost.", "Clean up inside Linux, or export it first."),
    (r"%LOCALAPPDATA%\Packages\Canonical*", "Ubuntu (WSL) disk", "review", "dev", "The whole Linux system you run inside Windows, with its files.", "Everything stored in that Linux system is lost.", "Clean up inside Linux, or export it first."),
    (r"%LOCALAPPDATA%\Packages\*WhatsApp*", "WhatsApp data", "review", "apps", "Messages, photos and videos kept by WhatsApp.", "Media may not be downloadable again.", "WhatsApp, Settings, Storage."),
    (r"%APPDATA%\Telegram Desktop", "Telegram data", "review", "apps", "Telegram's sign-in and cached media.", "Deleting all of it signs you out.", "Telegram, Settings, Advanced, Manage local storage."),
    (r"%USERPROFILE%\Downloads", "Downloads", "review", None, "Everything you have downloaded. Old installers and archives pile up here.", "Only you can tell what you still need.", "Sort by size and delete old installers first."),
    (r"%USERPROFILE%\Videos", "Videos", "review", None, "Your videos and screen recordings.", "Personal files can't be recreated.", "Move the ones you want to keep to an external drive or the cloud."),
    (r"%USERPROFILE%\Pictures", "Pictures", "review", None, "Your photos and screenshots.", "Personal files can't be recreated.", "Back them up before you remove anything."),
    (r"%USERPROFILE%\Documents", "Documents", "review", None, "Your documents, plus data some apps and games store here.", "Personal files can't be recreated.", "Look inside before you remove anything."),
    (r"%USERPROFILE%\Desktop", "Desktop", "review", None, "Files on your desktop.", "Personal files can't be recreated.", "Look inside before you remove anything."),
    (r"%LOCALAPPDATA%\Google\DriveFS", "Google Drive local files", "review", "apps", "Copies of your Google Drive files, kept so they open quickly.", "Files that haven't finished uploading would be lost.", "Check that syncing is done, then in Google Drive settings switch from mirroring to streaming."),
    (r"%APPDATA%\Subtitle Edit\SpeechToText", "Speech recognition models", "review", "apps", "Models Subtitle Edit uses to turn speech into subtitles.", "Automatic subtitles stop working until you download a model again.", "Keep the model you use and delete the others."),
    (r"%LOCALAPPDATA%\Packages\*UnigramPreview*", "Unigram (Telegram) data", "review", "apps", "Sign-in and media kept by the Unigram app.", "Deleting all of it signs you out.", "Unigram, Settings, Data and Storage, Storage Usage."),
    (r"%USERPROFILE%\.vscode\extensions", "VS Code extensions", "review", "dev", "Extensions you installed in VS Code.", "The extensions you remove stop working.", "VS Code, Extensions, then uninstall the ones you don't use."),
    (r"C:\XboxGames", "Xbox games", "review", "games", "Games installed from the Xbox app.", "The game is uninstalled. Saves are usually in the cloud.", "Xbox app or Settings, Apps, Installed apps."),
    (r"C:\Program Files (x86)\Steam\steamapps\common", "Steam games", "review", "games", "Games installed from Steam.", "You can download them again from your library.", "Steam, right-click a game, Manage, Uninstall."),
    (r"C:\Program Files\Epic Games", "Epic games", "review", "games", "Games installed from the Epic launcher.", "You can download them again from your library.", "Epic Games Launcher, Library, Uninstall."),
    (r"C:\Riot Games", "Riot games", "review", "games", "Valorant, League of Legends and similar.", "You can download them again.", "Settings, Apps, Installed apps."),
    (r"**\node_modules", "Node packages in a project", "review", "dev", "Packages one project has installed.", "That project won't run until you run npm install.", "Delete it in projects you no longer work on.", r"..\package.json"),
    (r"**\.venv", "Python environment", "review", "dev", "Packages one Python project has installed.", "That project won't run until you create the environment again.", "Delete it in projects you no longer work on.", "pyvenv.cfg"),
    (r"**\venv", "Python environment", "review", "dev", "Packages one Python project has installed.", "That project won't run until you create the environment again.", "Delete it in projects you no longer work on.", "pyvenv.cfg"),
    (r"**\env", "Python environment", "review", "dev", "Packages one Python project has installed.", "That project won't run until you create the environment again.", "Delete it in projects you no longer work on.", "pyvenv.cfg"),
    (r"**\target", "Rust build output", "review", "dev", "Compiled files from a Rust project.", "The next build takes longer.", "Run: cargo clean", r"..\Cargo.toml"),
    (r"**\build", "Flutter build output", "review", "dev", "Compiled files from a Flutter project.", "The next build takes longer.", "Run: flutter clean", r"..\pubspec.yaml"),
    (r"**\.next", "Next.js build output", "review", "dev", "Compiled files from a Next.js project.", "The next build takes longer.", "Delete this folder.", r"..\package.json"),
    (r"**\vendor", "PHP packages in a project", "review", "dev", "Packages one PHP project has installed.", "That project won't run until you run composer install.", "Delete it in projects you no longer work on.", r"..\composer.json"),
    (r"**\library", "Unity import cache", "review", "dev", "Copies of your assets that Unity prepares for the editor.", "Unity builds it again when you open the project, which can take a while.", "Close Unity, then delete the Library folder.", r"..\ProjectSettings\ProjectVersion.txt"),
    (r"**\.dart_tool", "Flutter tool files", "review", "dev", "Files Flutter and Dart generate for one project.", "Run flutter pub get before you open the project again.", "Run: flutter clean", r"..\pubspec.yaml"),

    # --- Keep ---
    (r"C:\pagefile.sys", "Virtual memory", "keep", "windows", "Extra memory Windows uses when RAM fills up.", "Apps can crash when memory runs out.", "Leave it to Windows."),
    (r"C:\swapfile.sys", "Virtual memory", "keep", "windows", "Extra memory Windows uses for Store apps.", "Apps can crash when memory runs out.", "Leave it to Windows."),
    (r"C:\$MFT.", "File index", "keep", "windows", "The disk's own list of every file on it.", "It can't be removed.", "Leave it to Windows."),
    (r"C:\Windows\Installer", "Installer records", "keep", "windows", "Files Windows needs to update, repair or uninstall your apps.", "You could no longer update or uninstall some apps.", "Uninstall apps you don't use. Never delete these by hand."),
    (r"C:\Windows\WinSxS", "Windows components", "keep", "windows", "Shared system files used by updates and Windows features.", "Windows may stop starting.", "In an administrator terminal, run: DISM /Online /Cleanup-Image /StartComponentCleanup"),
    (r"C:\Windows", "Windows", "keep", "windows", "The operating system itself.", "Your laptop may stop starting.", "Use Settings, System, Storage. Never delete files here by hand."),
    (r"C:\Recovery", "Windows recovery", "keep", "windows", "Files used to reset or repair Windows.", "You can't reset this PC.", "Leave it to Windows."),
    (r"C:\ProgramData", "Shared app data", "keep", "apps", "Settings and data apps share between users.", "Apps may lose settings or stop working.", "Uninstall apps you don't use."),
    (r"C:\ProgramData\Package Cache", "Installer records", "keep", "apps", "Files needed to repair or uninstall apps such as Visual Studio.", "You could no longer update or uninstall some apps.", "Uninstall apps you don't use."),
    (r"C:\Program Files", "Installed apps", "keep", "apps", "Apps installed for everyone on this laptop.", "Deleting folders leaves broken apps behind.", "Settings, Apps, Installed apps. Sort by size."),
    (r"C:\Program Files (x86)", "Installed apps", "keep", "apps", "Older 32-bit apps installed on this laptop.", "Deleting folders leaves broken apps behind.", "Settings, Apps, Installed apps. Sort by size."),
    (r"%LOCALAPPDATA%\Programs", "Installed apps", "keep", "apps", "Apps installed only for you.", "Deleting folders leaves broken apps behind.", "Settings, Apps, Installed apps. Sort by size."),
    (r"%USERPROFILE%\AppData", "App data", "keep", "apps", "Settings, sign-ins and data for your apps.", "Apps can lose settings or saved data.", "Clean the specific folders listed as safe instead."),
    (r"%USERPROFILE%\.ssh", "SSH keys", "keep", "dev", "Keys that sign you in to servers and GitHub.", "You could be locked out.", "Leave it alone."),
]

# How the app itself may clean a rule's folder. Rules not listed here only show their "how to clean" text.
#   bin      empty the Recycle Bin
#   old      delete contents, keeping files from the last day and files in use
#   files    delete contents, keeping files in use
#   folder   delete the whole folder, but only if no app has a file in it open
#   recycle  move to the Recycle Bin
#   other    a name from COMMANDS
CLEAN = {
    r"C:\$Recycle.Bin": "bin",
    r"%LOCALAPPDATA%\Temp": "old",
    r"%LOCALAPPDATA%\CrashDumps": "files",
    r"%LOCALAPPDATA%\NVIDIA\DXCache": "files",
    r"%LOCALAPPDATA%\AMD\DxCache": "files",
    r"%LOCALAPPDATA%\D3DSCache": "files",
    r"%LOCALAPPDATA%\pip\cache": "pip",
    r"%LOCALAPPDATA%\uv\cache": "uv",
    r"%LOCALAPPDATA%\npm-cache": "npm",
    r"%LOCALAPPDATA%\go-build": "go",
    r"%LOCALAPPDATA%\Pub\Cache": "dart",
    r"%USERPROFILE%\.gradle\caches": "folder",
    r"%USERPROFILE%\.cargo\registry": "folder",
    r"%APPDATA%\Code\CachedExtensionVSIXs": "folder",
    **{r[0]: "folder" for r in RULES if r[2] == "safe" and "*" in r[0]},  # browser and app caches
    r"**\node_modules": "folder",
    r"**\target": "folder",
    r"**\build": "folder",
    r"**\.next": "folder",
    r"**\vendor": "folder",
    r"**\.dart_tool": "folder",
    r"**\library": "folder",
    r"**\.venv": "recycle",
    r"**\venv": "recycle",
    r"**\env": "recycle",
}
# Each command is told exactly which folder to clean, so it can't touch another one. The folder goes in the environment,
# never on the command line: npm is a batch file, and a & in the path would start a second command.
COMMANDS = {
    "pip": (["pip", "cache", "purge"], {"PIP_CACHE_DIR": "{path}"}),
    "uv": (["uv", "cache", "clean"], {"UV_CACHE_DIR": "{path}"}),
    "npm": (["npm", "cache", "clean", "--force"], {"npm_config_cache": "{path}"}),
    "go": (["go", "clean", "-cache"], {"GOCACHE": "{path}"}),
    "dart": (["dart", "pub", "cache", "clean", "--force"], {"PUB_CACHE": "{path}"}),
}
# Items inside "review" folders that stand on their own, so the person can choose them one by one, like their own files.
# Only what an app downloads again or can do without. Never sign-ins, messages, databases or half of a tool.
PICKS = (
    r"%USERPROFILE%\.android\avd\*",
    r"%LOCALAPPDATA%\Android\Sdk\*",
    *(rf"%LOCALAPPDATA%\Android\Sdk\{n}\*" for n in ("ndk", "platforms", "build-tools", "sources", "cmake", "system-images")),
    r"%USERPROFILE%\.gradle\wrapper",
    r"%USERPROFILE%\.gradle\wrapper\dists",
    r"%USERPROFILE%\.gradle\wrapper\dists\*",
    r"%USERPROFILE%\.gradle\daemon",
    r"%USERPROFILE%\.cache\*",
    r"%USERPROFILE%\.cache\huggingface\hub",
    r"%USERPROFILE%\.nuget\packages\*",
    r"%USERPROFILE%\.nuget\packages\*\*",
    r"%LOCALAPPDATA%\ms-playwright\*",
    r"%APPDATA%\Subtitle Edit\SpeechToText\*",
    r"%APPDATA%\Subtitle Edit\SpeechToText\*\_models\*",
    r"%APPDATA%\Subtitle Edit\SpeechToText\*\models\*",
)
# Which setting decides how each of them is removed (settings.py). Everything else that can be cleaned is the person's own.
GROUPS = {p: "parts" if p.startswith("**") else "temp" if p.endswith(("\\Temp", "\\CrashDumps")) else "dev" if m in COMMANDS or ".gradle" in p or ".cargo" in p else "caches"
          for p, m in CLEAN.items() if m != "bin"}

# How projects are recognised: a Git repository, or a folder holding one of these files.
PROJECT_FILES = ("\\package.json", "\\pyproject.toml", "\\requirements.txt", "\\composer.json", "\\pubspec.yaml", "\\Cargo.toml", "\\go.mod", "\\pom.xml",
                 "\\build.gradle", "\\build.gradle.kts", "\\CMakeLists.txt", "\\Gemfile", "\\project.godot", ".sln", ".csproj")
# Folders in the user folder that hold tools and their packages, not the person's projects.
TOOL_FOLDERS = {"knime-workspace", "flutter", "fvm", "scoop", "go", "miniconda3", "anaconda3", "miniforge3"}
# Written by tools, so they say nothing about when someone last worked on a project.
GENERATED = {"node_modules", "vendor", "venv", ".venv", "env", "__pycache__", "build", "dist", "out", "target", "bin", "obj", "coverage", "pods", "ephemeral",
             ".next", ".nuxt", ".dart_tool", ".gradle", ".godot", ".idea", ".vscode", ".vs", ".vite", ".turbo", ".cache", ".pytest_cache", ".mypy_cache", ".ruff_cache", ".ipynb_checkpoints",
             "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lock", "bun.lockb", "composer.lock", "pubspec.lock", "next-env.d.ts", "local.properties",
             ".flutter-plugins", ".flutter-plugins-dependencies", ".phpunit.result.cache", "desktop.ini", "thumbs.db", ".ds_store"}
GENERATED_ENDINGS = (".log", ".pyc", ".tsbuildinfo", ".iml")

# Folder names that only decide the category (colour), never the advice.
CATEGORY_NAMES = {
    "games": {"games", "steam", "steamlibrary", "steamapps", "epic games", "riot games", "xboxgames", "wuthering waves", "genshin impact", "minecraft", ".minecraft", "roblox", "ea games", "ubisoft", "gog galaxy", "ldplayer"},
    "dev": {".android", ".gradle", ".cargo", ".rustup", ".nuget", ".m2", ".vscode", ".cursor", ".codex", ".claude", ".gemini", ".antigravity", ".antigravity-ide", ".docker", ".local", ".cache", "flutter", "msys64", "xampp",
            "nodejs", "go", "git", "dotnet", "jetbrains", "microsoft visual studio", "android", "androidstudioprojects", "python313", "docker", "wsl", "windows kits", "postgresql", "mysql", "miniconda3", "anaconda3", "node_modules"},
    "cache": {"cache", "caches", "code cache", "gpucache", "cachestorage", "temp", "tmp", "crashdumps", "crashpad"},
}
EXTENSIONS = {
    "media": "mp4 mkv mov avi webm wmv m4v mp3 wav flac m4a ogg aac jpg jpeg png gif webp heic bmp tif tiff raw cr2 nef arw dng psd psb ai prproj aep blend svg".split(),
    "docs": "pdf doc docx xls xlsx csv ppt pptx txt md odt ods odp epub rtf one".split(),
}
