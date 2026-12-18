# Hello! I created this program to learn Python and English. Some parts of the code were written by Claude Code AI, but then I rewrote the whole program from scratch. This is my idea and my small project. I hope you'll like it.

# Imports

import argparse
import hashlib
import json
import os
import sys
import tempfile
import time
import uuid
from datetime import datetime
from pathlib import Path
import requests
from watchdog.events import FileSystemEventHandler
from watchdog.observers import Observer
try:
    from winotify import Notification   # shows Windows toast notifications
except ImportError:
    Notification = None

# Settings

BASE_URL = "https://www.virustotal.com/api/v3"   # no trailing slash: paths start with "/"
APP_NAME = "vt-guard"   # the key is saved in %APPDATA%\vt-guard\config.json
ALLOW_UPLOAD = True
MAX_UPLOAD_SIZE = 32 * 1024 * 1024  # 32 MB in bytes
MIN_REQUEST_INTERVAL = 15  # seconds between requests
RATE_LIMIT_WAIT = 60  # seconds to wait after HTTP 429 (the free key limit is per minute)
ANALYZE_TIMEOUT = 300  # seconds
STALE_DAYS = 7
IGNORED_SUFFIXES = {".tmp", ".crdownload", ".part", ".partial", ".download"}
SPINNER = ["|", "/", "-", "\\"]   # defined outside f-string (backslash is not allowed inside f-string on Python < 3.12)

# decor

RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
GRAY = "\033[90m"
RESET = "\033[0m"
BANNER = r"""
╔════════════════════════════════════════════════════════════╗
║                                                            ║
║   ██╗   ██╗████████╗     ♦ F I L E   G U A R D ♦           ║
║   ██║   ██║╚══██╔══╝     ═══════════════════════           ║
║   ██║   ██║   ██║        ► VirusTotal API v3               ║
║   ╚██╗ ██╔╝   ██║        ► watch · scan · rescan           ║
║    ╚████╔╝    ██║        ► SHA-256 hash lookup             ║
║     ╚═══╝     ╚═╝                                          ║
║                                                            ║
║                                             made in zvp ♥  ║
╚════════════════════════════════════════════════════════════╝
"""
HELP = f"""
{CYAN}help{RESET} - Show this help message
{CYAN}list{RESET} - List all monitored files
{CYAN}chk X{RESET} - check a file; X = number from list, file name, or path
{CYAN}cak{RESET} - Change API key
{CYAN}!cmd{RESET} - run a system command
{CYAN}cls{RESET} - Clear the console
{CYAN}quit{RESET} - Exit the program
"""

# global variables
API_KEY = None
_last_request_time = 0
pending = []   # new files found by the watcher


# functions

def setup_console():
    if os.name == "nt":
        os.system("")  # empty command, but it enables ANSI colors on Windows
    try:
        sys.stdout.reconfigure(encoding="utf-8")  # so the banner is printed correctly
    except (AttributeError, OSError):
        pass


def show_banner(subtitle=""):
    print(CYAN + BANNER + RESET)
    print(f"{CYAN}  F I L E   G U A R D{RESET}  {GRAY}· VirusTotal{RESET}")
    if subtitle:
        print(f"  {GRAY}{subtitle}{RESET}")
    print(GRAY + "  " + "· " * 20 + RESET)
    print()


def get_config_path():
    # %APPDATA% does not depend on where the program is launched from,
    # so it works for both .py and .exe (a --onefile .exe unpacks into a temp folder)
    base = os.environ.get("APPDATA")   # C:\Users\<name>\AppData\Roaming
    folder = Path(base) / APP_NAME if base else Path.home() / f".{APP_NAME}"
    folder.mkdir(parents=True, exist_ok=True)
    return folder / "config.json"


def load_api_key():
    try:
        data = json.loads(get_config_path().read_text(encoding="utf-8"))
        return data.get("api_key") or None
    except (FileNotFoundError, json.JSONDecodeError):
        return None


def save_api_key(key):
    get_config_path().write_text(json.dumps({"api_key": key}), encoding="utf-8")


def ask_api_key(allow_cancel=False):
    while True:
        hint = " (empty = cancel)" if allow_cancel else ""
        key = input(f"{CYAN}Enter your VirusTotal API key{hint}: {RESET}").strip()
        if not key and allow_cancel:
            return None
        if len(key) == 64 and key.isalnum():   # VirusTotal keys are 64 characters
            return key
        print(f"{YELLOW}This does not look like a key (64 characters expected).{RESET}")


def get_or_ask_api_key():
    """Called at startup: loads the saved key, or asks for it on the first run."""
    global API_KEY
    API_KEY = load_api_key()
    if API_KEY:
        return
    print(f"{YELLOW}First run: a VirusTotal API key is needed.{RESET}")
    API_KEY = ask_api_key()
    save_api_key(API_KEY)
    print(f"{GREEN}Key saved.{RESET}")


def change_api_key():
    """The CAK command: asks for a new key and saves it."""
    global API_KEY
    new_key = ask_api_key(allow_cancel=True)
    if new_key is None:
        print(f"{YELLOW}Cancelled.{RESET}")
        return
    API_KEY = new_key
    save_api_key(new_key)
    print(f"{GREEN}Key changed.{RESET}")


def throttle():
    global _last_request_time
    wait = MIN_REQUEST_INTERVAL - (time.time() - _last_request_time)
    if wait > 0:
        time.sleep(wait)
    _last_request_time = time.time()   # always update, not only after waiting


def vt_request(method, path, **kwargs):
    while True:
        throttle()
        response = requests.request(
            method, BASE_URL + path, headers={"x-apikey": API_KEY}, timeout=60, **kwargs
        )
        if response.status_code == 429:
            print(f"{YELLOW}Rate limit exceeded. Waiting for {RATE_LIMIT_WAIT} seconds...{RESET}")
            time.sleep(RATE_LIMIT_WAIT)
            # rewind uploaded file objects before retrying
            for item in (kwargs.get("files") or {}).values():
                obj = item[1] if isinstance(item, tuple) else item
                if hasattr(obj, "seek"):
                    obj.seek(0)
            continue
        return response   # the response was never returned before


def get_file_attributes(sha256):
    response = vt_request("GET", f"/files/{sha256}")
    if response.status_code == 404:
        return None
    response.raise_for_status()
    return response.json()["data"]["attributes"]


def request_rescan(sha256):
    response = vt_request("POST", f"/files/{sha256}/analyse")
    response.raise_for_status()
    return response.json()["data"]["id"]


def upload_file(path):
    with open(path, "rb") as f:
        files = {"file": (path.name, f)}
        response = vt_request("POST", "/files", files=files)
    response.raise_for_status()
    return response.json()["data"]["id"]


def wait_for_analysis(analysis_id):
    deadline = time.time() + ANALYZE_TIMEOUT
    tick = 0
    while time.time() < deadline:
        response = vt_request("GET", f"/analyses/{analysis_id}")
        response.raise_for_status()
        attributes = response.json()["data"]["attributes"]
        if attributes["status"] == "completed":
            print()
            return attributes["stats"]
        tick += 1
        print(f"\r Waiting for analysis to complete... {SPINNER[tick % 4]} ", end="", flush=True)
        time.sleep(10)
    print()
    print(f"{YELLOW}Analysis timed out.{RESET}")
    return None


def sha256_of_file(path):
    sha256 = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def wait_until_stable(path, checks=3, interval=1.0):
    last_size, stable = -1, 0
    while stable < checks:
        try:
            size = path.stat().st_size
        except OSError:
            return False
        stable = stable + 1 if size == last_size else 0
        last_size = size
        time.sleep(interval)
    return last_size > 0


def age_in_days(timestamp):
    return (time.time() - timestamp) / 86400


def print_report(name, sha256, stats, checked_at=None):
    print(f"{CYAN}File:{RESET} {name}")
    print(f"{CYAN}SHA-256:{RESET} {sha256}")
    if checked_at:
        when = datetime.fromtimestamp(checked_at).strftime("%d.%m.%Y %H:%M")
        print(f"{CYAN}Checked at:{RESET} {when} ({age_in_days(checked_at):.0f} days ago)")
    if not stats:   # now outside of "if checked_at"
        print(f"{YELLOW}No report available.{RESET}\n")
        return
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)
    total = malicious + suspicious + stats.get("harmless", 0) + stats.get("undetected", 0)
    print(f"{CYAN}Detections:{RESET} {malicious} malicious, {suspicious} suspicious, {total} total")
    if malicious > 0:
        print(f"{RED}Warning: This file is flagged as malicious!{RESET}")
    elif suspicious > 0:
        print(f"{YELLOW}Warning: This file is flagged as suspicious!{RESET}")
    else:
        print(f"{GREEN}This file appears to be clean.{RESET}")
    print(f"  {GRAY}https://www.virustotal.com/gui/file/{sha256}{RESET}\n")
    if checked_at and age_in_days(checked_at) > STALE_DAYS:
        print(f"{YELLOW}Note: This report is older than {STALE_DAYS} days. Consider rescanning the file.{RESET}")


def upload_and_report(path, sha256):
    print(f"{YELLOW}VirusTotal does not know this file.{RESET}")
    if not ALLOW_UPLOAD:
        print(f"{YELLOW}Upload is disabled (ALLOW_UPLOAD = False). Cannot upload {path}.{RESET}")
        return   # was not indented: the function always returned here
    if path.stat().st_size > MAX_UPLOAD_SIZE:
        print(f"{YELLOW}File {path} exceeds the maximum upload size of {MAX_UPLOAD_SIZE // (1024 * 1024)} MB.{RESET}")
        return
    answer = input(f"{YELLOW}Upload {path.name} for analysis? It will become visible to other people. (y/n): {RESET}")
    if answer.strip().lower() not in ("y", "yes", "д", "да"):
        print(f"{YELLOW}Upload cancelled. {path} was not uploaded for analysis.{RESET}")
        return
    analysis_id = upload_file(path)
    stats = wait_for_analysis(analysis_id)
    print_report(path.name, sha256, stats, time.time())


def quick_check(path, sha256):
    attrs = get_file_attributes(sha256)
    if attrs is None:
        upload_and_report(path, sha256)
        return
    print_report(
        path.name,
        sha256,
        attrs.get("last_analysis_stats"),
        attrs.get("last_analysis_date"),
    )


def rescan(path, sha256):
    if get_file_attributes(sha256) is None:
        upload_and_report(path, sha256)
        return
    print(f"{YELLOW}Requesting rescan for {path}...{RESET}")
    analysis_id = request_rescan(sha256)
    stats = wait_for_analysis(analysis_id)
    print_report(path.name, sha256, stats, time.time())


def check_menu(path):
    if not path.is_file():
        print(f"{YELLOW}Error: {path} is not a valid file.{RESET}")
        return
    print(f"{CYAN}Checking file: {path}{RESET}")
    sha256 = sha256_of_file(path)
    while True:
        print(f"\n{CYAN}Choose an option:{RESET}")
        print(f"  {CYAN}1{RESET} - Quick check (lookup by SHA-256)")
        print(f"  {CYAN}2{RESET} - Rescan (request a new analysis)")
        print(f"  {CYAN}3{RESET} - Cancel")
        choice = input(f"{CYAN}Enter your choice (1-3): {RESET}").strip()
        try:
            if choice == "1":
                quick_check(path, sha256)
                break
            elif choice == "2":
                rescan(path, sha256)
                break
            elif choice == "3":
                print(f"{YELLOW}Skipping {path}.{RESET}")
                break
            else:
                print(f"{YELLOW}Invalid choice. Please enter 1, 2, or 3.{RESET}")
        except requests.RequestException as error:
            print(f"{RED}Error during VirusTotal request: {error}{RESET}")


def make_launcher(path):
    folder = Path(tempfile.gettempdir()) / "vt_guard"
    folder.mkdir(exist_ok=True)
    bat = folder / f"scan_{uuid.uuid4().hex[:8]}.bat"
    file_arg = str(path).replace("%", "%%")
    if getattr(sys, "frozen", False):   # running as .exe: sys.executable is the program itself
        run_line = f'"{sys.executable}" scan "{file_arg}"'
    else:                               # running as .py: python + script path
        script = Path(__file__).resolve()
        run_line = f'"{sys.executable}" "{script}" scan "{file_arg}"'
    bat.write_text(
        "@echo off\r\n"
        "chcp 65001 >nul\r\n"
        "title VT File Guard\r\n"
        f"{run_line}\r\n"
        "pause\r\n",
        encoding="utf-8",
    )
    return bat


def notify_new_file(path):
    if Notification is None:
        print(f"{YELLOW}Notification library not available. Cannot show notification for {path}.{RESET}")
        return
    try:
        toast = Notification(
            app_id="VT File Guard",
            title="New file detected",
            msg=f"{path.name}\nClick to check for viruses",
            duration="long",
            launch=str(make_launcher(path)),
        )
        toast.show()
    except Exception as error:
        print(f"{YELLOW}Could not show notification: {error}{RESET}")


class NewFileHandler(FileSystemEventHandler):
    def __init__(self):
        super().__init__()
        self.seen = set()

    def _handle(self, raw_path):
        try:
            self._process(Path(raw_path))
        except Exception as error:   # never let the watchdog thread die
            print(f"\n{RED}Watcher error: {error}{RESET}")

    def _process(self, path):
        if path in self.seen or path.suffix.lower() in IGNORED_SUFFIXES:
            return
        self.seen.add(path)
        if not path.is_file() or not wait_until_stable(path):
            self.seen.discard(path)   # allow another try if this file shows up again
            return
        pending.append(path)
        print(f"\n{YELLOW} new file #{len(pending)}: {path.name}{RESET}")
        notify_new_file(path)

    # these two methods were outside of the class (wrong indentation)
    def on_created(self, event):
        if not event.is_directory:
            self._handle(event.src_path)

    def on_moved(self, event):
        if not event.is_directory:
            self._handle(event.dest_path)


def find_file(argument, folder):
    text = argument.strip().strip('"')
    if not text:
        return None
    if text.isdigit():
        number = int(text)
        if 1 <= number <= len(pending):
            return pending[number - 1]
        return None
    as_path = Path(text)
    if as_path.is_file():
        return as_path
    in_folder = folder / text
    if in_folder.is_file():
        return in_folder
    for path in pending:
        if text.lower() in path.name.lower():
            return path
    return None


def run_watch(folder):
    show_banner("launch protection")
    observer = Observer()                                   # was: Observer (no call)
    observer.schedule(NewFileHandler(), str(folder), recursive=False)
    observer.start()                                        # was: observer.start (no call)
    print(f"Watching the folder: {folder}")
    print(HELP)
    try:
        while True:                                         # was: "while:"
            try:
                line = input(f"{CYAN}vt>{RESET} ").strip()
            except EOFError:
                break
            if not line:
                continue
            if line.startswith("!"):                        # was: startswitch
                os.system(line[1:])
                continue
            command, _, argument = line.partition(" ")      # was: agument
            command = command.lower()
            if command in ("quit", "exit", "q"):
                break
            elif command in ("cls", "clear"):
                os.system("cls" if os.name == "nt" else "clear")
            elif command == "help":
                print(HELP)
            elif command == "cak":
                change_api_key()
            elif command == "list":
                if not pending:
                    print("No new files yet")
                for number, path in enumerate(pending, start=1):
                    print(f" {number}. {path}")
            elif command == "chk":
                found = find_file(argument, folder)
                if found:
                    try:
                        check_menu(found)
                    except KeyboardInterrupt:
                        print(f"\n{YELLOW}Check cancelled.{RESET}")
                else:
                    print(f"{YELLOW}File not found.{RESET}")
            else:
                print("Unknown command. Enter help.")
    except KeyboardInterrupt:
        pass
    finally:
        observer.stop()
        observer.join()
        print("\n Protection stopped.")


def run_scan(file_path):
    show_banner("Preparing the test")
    check_menu(Path(file_path))


def main():
    setup_console()
    parser = argparse.ArgumentParser(description="VT File Guard")
    sub = parser.add_subparsers(dest="mode")
    watch_parser = sub.add_parser("watch", help="watch a folder")
    watch_parser.add_argument("folder", nargs="?", default=str(Path.home() / "Downloads"))
    scan_parser = sub.add_parser("scan", help="check one file")
    scan_parser.add_argument("file")
    args = parser.parse_args()
    get_or_ask_api_key()   # after parse_args, so "--help" works without a key
    if args.mode == "scan":
        run_scan(args.file)
    else:
        folder = Path(getattr(args, "folder", None) or Path.home() / "Downloads")
        if not folder.is_dir():
            sys.exit(f"Folder not found: {folder}")
        run_watch(folder)


if __name__ == "__main__":
    main()
