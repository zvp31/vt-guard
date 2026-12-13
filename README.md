# VT File Guard

A small console tool for Windows that watches a folder (Downloads by default) and helps you check new files with the [VirusTotal](https://www.virustotal.com) API v3.

When a new file appears, you get a Windows notification. Click it, and a console opens where you can check the file by its SHA-256 hash, or ask VirusTotal to scan it again.

## About this project

This is my **first project**. I made it to learn Python and English.

The first version of the program was written by an AI. After that, I rewrote the code from scratch myself, so the idea and the final design are mine. While fixing bugs in my version, I got help from Claude (an AI assistant).

Feedback and advice are welcome!

## Features

- Watches a folder and detects new files (temporary download files like `.crdownload` are ignored)
- Windows toast notification for every new file
- **Quick check**: looks up the file by SHA-256, so the file is not uploaded
- **Rescan**: asks VirusTotal to analyse the file again with fresh antivirus databases
- Offers to upload the file if VirusTotal does not know it (always asks first)
- Warns if the existing report is older than 7 days
- Respects the free API key rate limit

## Requirements

- Windows 10 or 11 (notifications work only on Windows)
- Python 3.9 or newer
- A free VirusTotal account (for the API key)

## Installation

1. Download or clone this repository:

   ```
   git clone https://github.com/<your-name>/<your-repo>.git
   cd <your-repo>
   ```

2. Install the dependencies:

   ```
   python -m pip install -r requirements.txt
   ```

   If `python` is not found, use `py -m pip install -r requirements.txt`.

   The dependencies are `requests`, `watchdog` and `winotify`.

## Adding your API key

1. Sign in at [virustotal.com](https://www.virustotal.com).
2. Click your profile icon and open **API key**, then copy the key.
3. Give the key to the program in **one** of these ways:

**Option A: key file (recommended).** Create a file named `vt_api_key.txt` next to the script and paste the key into it as a single line:

```
your_api_key_here
```

**Option B: environment variable.** Run this once in the Windows console, then open a new console:

```
setx VT_API_KEY "your_api_key_here"
```

The program checks the `VT_API_KEY` variable first, and then the `vt_api_key.txt` file.

Why Option A is recommended: the console that opens when you click a notification is not started from your own console, so a variable set only in your current window is not visible there.

> **Never publish your key.** `vt_api_key.txt` is listed in `.gitignore`, so Git will not add it. Do not paste the key into the code or into issues.

## Usage

### Watch a folder

```
python vt_guard.py watch
```

By default it watches your `Downloads` folder. To watch another folder:

```
python vt_guard.py watch "D:\Some\Folder"
```

You can also double-click `start_vt_guard.bat` to start the program in a console.

Commands inside the program:

| Command | What it does |
|---|---|
| `help` | Show the list of commands |
| `list` | List all new files found since the start |
| `check X` | Check a file; `X` is a number from `list`, a file name (or part of it), or a full path. You can drag a file into the window |
| `!command` | Run any Windows command, for example `!dir` |
| `cls` / `clear` | Clear the console |
| `quit` / `exit` / `q` | Exit |

### Check a single file

```
python vt_guard.py scan "C:\path\to\file.exe"
```

This is also what runs when you click a notification.

### Check menu

```
1 - Quick check (lookup by SHA-256)
2 - Rescan (request a new analysis)
3 - Cancel
```

## Settings

At the top of `vt_guard.py` you can change:

| Setting | Default | Meaning |
|---|---|---|
| `ALLOW_UPLOAD` | `True` | Set to `False` to never upload files |
| `MAX_UPLOAD_SIZE` | 32 MB | Maximum file size for upload |
| `MIN_REQUEST_INTERVAL` | 15 s | Pause between API requests |
| `RATE_LIMIT_WAIT` | 60 s | Pause after the "too many requests" error |
| `ANALYZE_TIMEOUT` | 300 s | How long to wait for an analysis |
| `STALE_DAYS` | 7 | After this many days a report is called old |
| `IGNORED_SUFFIXES` | `.tmp`, `.crdownload`, ... | Temporary files that are ignored |

## Good to know

- **Privacy:** files uploaded to VirusTotal become available to other people. The program always asks before uploading. A quick check sends only the hash, not the file.
- **Limits:** a free API key has a small request limit (about 4 requests per minute and a daily quota), so the program makes pauses between requests.
- **Not a replacement for an antivirus.** "No threats found" is not a guarantee that a file is safe.
- Files larger than 32 MB cannot be uploaded with this version. A quick check by hash still works for them.

## Troubleshooting

- **No notifications:** make sure `winotify` is installed (`python -m pip install winotify`) and that Windows "Do not disturb" / "Focus assist" is off.
- **"API key not found":** check that `vt_api_key.txt` is in the same folder as the script, or that you opened a *new* console after `setx`.
- **The console opened by the notification closes or shows an error:** use the key file (Option A).
- **The program does not see new files:** check the folder path printed after `Watching the folder:`.

## Disclaimer

This is a learning project. It is not affiliated with VirusTotal. Use it at your own risk and follow the [VirusTotal terms of service](https://www.virustotal.com/gui/terms-of-service).

