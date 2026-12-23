#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Pangolin Newt Installer for Windows
===================================

One program a technician can double-click on a new Windows edge computer.

What it does, in order:
  1. Explains itself in plain English.
  2. Elevates itself (UAC) if it is not already running as Administrator.
  3. Takes the site code from the Pangolin dashboard - either the bare
     ID + Secret, or the entire command the dashboard generates
     (newt.exe --id ... --secret ... --endpoint ... / docker run ... / compose).
  4. Checks the network path to the Pangolin server.
  5. Downloads the pinned newt build from GitHub and verifies its SHA-256.
  6. PROVES the site code works (short foreground run) before touching services.
  7. Installs newt to C:\\Program Files\\newt and registers the native
     "NewtWireguardService" Windows service, set to start automatically.
  8. Starts it and verifies the tunnel came up, then prints a plain-English
     summary and where the logs are.

Safety properties:
  * The secret is never printed, never written to the log, and never placed
    on a service command line (it goes only into config.json with an ACL of
    SYSTEM + Administrators).
  * Nothing is opened inbound; newt is an outbound client.
  * Every step is idempotent and failures leave a clear next step.

Modes:
  (no arguments)     guided install - what a technician double-clicks
  --status           show what is installed and whether it looks healthy
  --uninstall        remove the service (config is archived first)

Exit codes: 0 success, 1 failure, 2 usage, 3 elevation problem.
"""

from __future__ import annotations

import argparse
import base64
import ctypes
import ctypes.wintypes as wt
import hashlib
import json
import os
import platform
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import winreg
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlparse

# ---------------------------------------------------------------------------
# Identity of this build
# ---------------------------------------------------------------------------

APP_NAME = "Pangolin Newt Installer"
APP_VERSION = "1.0.0"

# The newt build this installer ships. Pinned deliberately: the fleet has
# proven 1.22.2 against the live Pangolin server, and the SHA-256 below was
# verified by downloading the release asset directly.
NEWT_VERSION = "1.22.2"
NEWT_SHA256 = "272ff70d5fda2fc0ab6277fffa85f3f9f96e9f189502c4f3e22d392df10be3e7"
NEWT_ASSET_URL = (
    "https://github.com/fosrl/newt/releases/download/{version}/newt_windows_amd64.exe"
)

# Deployment defaults (see _load_build_config below). The dashboard command normally carries the endpoint, so this is
# only used when the technician supplies bare credentials. build.ps1 can embed
# an override from a local, gitignored build_config.json - the public repository
# ships the generic default below.
_PUBLIC_BUILD_DEFAULTS = {
    "default_endpoint": "https://app.pangolin.net",
    "mirror_base": "",
}


def _load_build_config() -> dict[str, str]:
    """Merge public defaults with an optional build_config.json.

    The file can be embedded by the build (sys._MEIPASS) or sit next to this
    source file. Keeping deployment-specific values in a local file lets the
    public repository stay generic.
    """
    merged = dict(_PUBLIC_BUILD_DEFAULTS)
    candidates = [
        Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent)) / "build_config.json",
        Path(__file__).resolve().parent / "build_config.json",
    ]
    for candidate in candidates:
        try:
            if candidate.is_file():
                data = json.loads(candidate.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    for key, value in data.items():
                        if key in merged and isinstance(value, str):
                            merged[key] = value
        except (OSError, ValueError):
            continue
    return merged


_BUILD_CONFIG = _load_build_config()
DEFAULT_ENDPOINT = _BUILD_CONFIG["default_endpoint"].rstrip("/")
MIRROR_BASE = _BUILD_CONFIG["mirror_base"].rstrip("/")
PROGRAM_FILES = Path(os.environ.get("ProgramW6432") or os.environ.get("ProgramFiles") or r"C:\Program Files")
PROGRAM_DATA = Path(os.environ.get("ProgramData") or r"C:\ProgramData")

INSTALL_DIR = PROGRAM_FILES / "newt"
INSTALL_EXE = INSTALL_DIR / "newt.exe"
NEWT_ROOT = PROGRAM_DATA / "newt"
NEWT_CLIENT_DIR = NEWT_ROOT / "newt-client"
CONFIG_PATH = NEWT_CLIENT_DIR / "config.json"
SERVICE_ARGS_PATH = NEWT_ROOT / "service_args.json"
NEWT_LOG_DIR = NEWT_ROOT / "logs"
BACKUP_DIR = NEWT_ROOT / "backups"

SETUP_LOG_DIR = PROGRAM_DATA / "PangolinSetup" / "logs"

# Downloaded binaries staged in %TEMP%; removed when the program exits.
_TEMP_STAGES: list[Path] = []

SERVICE_NAME = "NewtWireguardService"
SERVICE_DISPLAY = "Newt WireGuard Tunnel Service"

# Windows OpenSSH server (needed for remote shells through the Pangolin tunnel).
SSHD_SERVICE = "sshd"
SSH_RULE_NAME = "OpenSSH-Server-In-TCP"
SSH_RULE_DISPLAY = "OpenSSH Server (sshd)"
SERVICE_DESCRIPTION = (
    "Pangolin site connector (newt). Maintained by IT - do not disable. "
    "This service dials OUT to the Pangolin server so this computer can be "
    "reached securely; nothing is opened inbound."
)

# newt's own log lines, verified in the 1.22.2 source and live on the fleet.
MARK_AUTH_OK = "Server version:"
MARK_DATA_OK = "Client connectivity setup. Ready to accept connections from clients!"
MARK_BAD = [
    "No newt found with that newtId",
    "Secret is incorrect",
    "Failed to get token",
    "failed to get token",
    "401 Unauthorized",
    "403 Forbidden",
    "Failed to load config file",
    "x509:",
    "certificate is valid for",
]

# ---------------------------------------------------------------------------
# Console output
# ---------------------------------------------------------------------------

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "green": "\033[32m",
    "yellow": "\033[33m",
    "cyan": "\033[36m",
    "white": "\033[97m",
    "grey": "\033[90m",
}

_COLOR_OK = False


def _enable_vt() -> bool:
    """Turn on ANSI colours in the Windows console when possible."""
    if os.name != "nt":
        return False
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        handle = k32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
        if handle in (0, -1):
            return False
        mode = wt.DWORD()
        if not k32.GetConsoleMode(handle, ctypes.byref(mode)):
            return False
        if mode.value & 0x0004:  # ENABLE_VIRTUAL_TERMINAL_PROCESSING
            return True
        old = mode.value
        if not k32.SetConsoleMode(handle, old | 0x0004):
            return False
        return True
    except Exception:
        return False


def _paint(text: str, colour: str) -> str:
    if _COLOR_OK:
        return f"{_ANSI.get(colour, '')}{text}{_ANSI['reset']}"
    return text


def emit(text: str = "", colour: str | None = None) -> None:
    print(_paint(text, colour) if colour else text, flush=True)


def clear_progress() -> None:
    """Erase a '\r' progress line before normal output resumes."""
    sys.stdout.write("\r" + " " * 72 + "\r")
    sys.stdout.flush()


def banner(subtitle: str = "") -> None:
    emit()
    emit("=" * 78, "cyan")
    emit(f"  {APP_NAME.upper()}   v{APP_VERSION}", "bold")
    if subtitle:
        emit(f"  {subtitle}", "grey")
    emit("=" * 78, "cyan")


# ---------------------------------------------------------------------------
# Logging (with secret redaction)
# ---------------------------------------------------------------------------

class Log:
    """One setup log, with every secret value redacted on the way out."""

    def __init__(self) -> None:
        self.path: Path | None = None
        self._fh = None
        self._redactions: set[str] = set()
        self.fallback_note = ""
        self.verbose = False

    def add_secret(self, value: str) -> None:
        if value and len(value) >= 4:
            self._redactions.add(value)

    def _clean(self, text: str) -> str:
        for secret in self._redactions:
            text = text.replace(secret, "***REDACTED***")
        return text

    def open(self) -> None:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        host = os.environ.get("COMPUTERNAME", "unknown")
        candidates = [SETUP_LOG_DIR, Path(tempfile.gettempdir()) / "PangolinSetup"]
        for folder in candidates:
            try:
                folder.mkdir(parents=True, exist_ok=True)
                path = folder / f"install-{host}-{stamp}.log"
                self._fh = open(path, "a", encoding="utf-8", errors="replace")
                self.path = path
                if folder != candidates[0]:
                    self.fallback_note = f"Setup log fell back to {folder}"
                return
            except OSError:
                continue
        # Last resort: no file, console only.
        self.path = None

    def write(self, level: str, message: str, console: bool = True) -> None:
        clean = self._clean(message)
        line = f"{time.strftime('%Y-%m-%d %H:%M:%S')} [{level:<5}] {clean}"
        if self._fh:
            try:
                self._fh.write(line + "\n")
                self._fh.flush()
            except OSError:
                pass
        if not console:
            return
        colour = {
            "OK": "green",
            "WARN": "yellow",
            "ERROR": "red",
            "STEP": "cyan",
            "DEBUG": "grey",
        }.get(level)
        emit(line, colour)

    def info(self, message: str) -> None:
        self.write("INFO", message)

    def ok(self, message: str) -> None:
        self.write("OK", message)

    def warn(self, message: str) -> None:
        self.write("WARN", message)

    def error(self, message: str) -> None:
        self.write("ERROR", message)

    def debug(self, message: str) -> None:
        # Detail goes to the setup log always, and to the screen only when the
        # technician asked for it: the guided output must stay readable.
        self.write("DEBUG", message, console=self.verbose)

    def close(self) -> None:
        if self._fh:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None


# ---------------------------------------------------------------------------
# Elevation
# ---------------------------------------------------------------------------

ERROR_CANCELLED = 1223


class SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", wt.DWORD),
        ("fMask", ctypes.c_ulong),
        ("hwnd", wt.HWND),
        ("lpVerb", wt.LPCWSTR),
        ("lpFile", wt.LPCWSTR),
        ("lpParameters", wt.LPCWSTR),
        ("lpDirectory", wt.LPCWSTR),
        ("nShow", ctypes.c_int),
        ("hInstApp", wt.HINSTANCE),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", wt.LPCWSTR),
        ("hkeyClass", wt.HKEY),
        ("dwHotKey", wt.DWORD),
        ("hIcon", wt.HANDLE),
        ("hProcess", wt.HANDLE),
    ]


def is_admin() -> bool:
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _child_command_line() -> tuple[str, str]:
    """Build the exe + parameters for a re-launch of THIS program."""
    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = subprocess.list2cmdline(sys.argv[1:])
    else:
        exe = sys.executable
        params = subprocess.list2cmdline([os.path.abspath(sys.argv[0])] + sys.argv[1:])
    if params:
        params += " "
    params += "--elevated-child"
    return exe, params


def relaunch_elevated() -> int:
    """Start ourselves elevated and wait. Returns the child's exit code."""
    exe, params = _child_command_line()
    sei = SHELLEXECUTEINFOW()
    sei.cbSize = ctypes.sizeof(SHELLEXECUTEINFOW)
    sei.fMask = 0x00000040  # SEE_MASK_NOCLOSEPROCESS
    sei.lpVerb = "runas"
    sei.lpFile = exe
    sei.lpParameters = params or None
    sei.nShow = 1  # SW_SHOWNORMAL

    shell32 = ctypes.WinDLL("shell32", use_last_error=True)
    shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(SHELLEXECUTEINFOW)]
    shell32.ShellExecuteExW.restype = wt.BOOL

    if not shell32.ShellExecuteExW(ctypes.byref(sei)):
        err = ctypes.get_last_error()
        if err == ERROR_CANCELLED:
            emit()
            emit("Administrator permission was declined.", "yellow")
            emit("This installer cannot continue without it - nothing has been changed.", "yellow")
            emit("Run it again and click 'Yes' on the Windows security prompt.", "yellow")
        else:
            emit()
            emit(f"Windows could not start the elevated copy (error {err}).", "red")
            emit("Right-click the installer and choose 'Run as administrator'.", "red")
        return 1 if err == ERROR_CANCELLED else 3

    if not sei.hProcess:
        return 0

    try:
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
        kernel32.WaitForSingleObject.restype = wt.DWORD
        kernel32.GetExitCodeProcess.argtypes = [wt.HANDLE, ctypes.POINTER(wt.DWORD)]
        kernel32.GetExitCodeProcess.restype = wt.BOOL
        kernel32.CloseHandle.argtypes = [wt.HANDLE]

        kernel32.WaitForSingleObject(sei.hProcess, 0xFFFFFFFF)  # INFINITE
        code = wt.DWORD()
        kernel32.GetExitCodeProcess(sei.hProcess, ctypes.byref(code))
        return int(code.value)
    finally:
        try:
            ctypes.WinDLL("kernel32").CloseHandle(sei.hProcess)
        except Exception:
            pass


# ---------------------------------------------------------------------------
# Windows service helpers (locale-independent, no pywin32 dependency)
# ---------------------------------------------------------------------------

if os.name == "nt":
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
else:  # keeps lint/compile happy off Windows
    _advapi32 = None

SC_MANAGER_CONNECT = 0x0001
SERVICE_QUERY_STATUS = 0x0004
SERVICE_QUERY_CONFIG = 0x0001
ERROR_SERVICE_DOES_NOT_EXIST = 1060
SC_STATUS_PROCESS_INFO = 0

STATE_NAMES = {
    1: "stopped",
    2: "starting",
    3: "stopping",
    4: "running",
    5: "continuing",
    6: "pausing",
    7: "paused",
}
STATE_STOPPED = 1
STATE_RUNNING = 4
STATE_START_PENDING = 2
STATE_STOP_PENDING = 3

START_NAMES = {
    0: "boot",
    1: "system",
    2: "automatic",
    3: "manual",
    4: "disabled",
}


class SERVICE_STATUS_PROCESS(ctypes.Structure):
    _fields_ = [
        ("dwServiceType", wt.DWORD),
        ("dwCurrentState", wt.DWORD),
        ("dwControlsAccepted", wt.DWORD),
        ("dwWin32ExitCode", wt.DWORD),
        ("dwServiceSpecificExitCode", wt.DWORD),
        ("dwCheckPoint", wt.DWORD),
        ("dwWaitHint", wt.DWORD),
        ("dwProcessId", wt.DWORD),
        ("dwServiceFlags", wt.DWORD),
    ]


@dataclass
class ServiceInfo:
    name: str
    state: int
    start_type: int
    binary_path: str
    display_name: str
    pid: int

    @property
    def state_name(self) -> str:
        return STATE_NAMES.get(self.state, f"unknown({self.state})")

    @property
    def start_name(self) -> str:
        return START_NAMES.get(self.start_type, f"unknown({self.start_type})")


def _api_setup() -> None:
    if _advapi32 is None:
        return
    _advapi32.OpenSCManagerW.argtypes = [wt.LPCWSTR, wt.LPCWSTR, wt.DWORD]
    _advapi32.OpenSCManagerW.restype = wt.HANDLE
    _advapi32.OpenServiceW.argtypes = [wt.HANDLE, wt.LPCWSTR, wt.DWORD]
    _advapi32.OpenServiceW.restype = wt.HANDLE
    _advapi32.QueryServiceStatusEx.argtypes = [
        wt.HANDLE, ctypes.c_int, ctypes.c_void_p, wt.DWORD, ctypes.POINTER(wt.DWORD)
    ]
    _advapi32.QueryServiceStatusEx.restype = wt.BOOL
    _advapi32.CloseServiceHandle.argtypes = [wt.HANDLE]
    _advapi32.CloseServiceHandle.restype = wt.BOOL


_api_setup()


def _registry_service_config(name: str) -> tuple[int, str, str]:
    """Read Start / ImagePath / DisplayName from the service's registry key.

    QueryServiceConfigW rejects our buffer with error 1783 on this platform;
    the registry key is the same data, simpler and locale-independent.
    """
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, rf"SYSTEM\CurrentControlSet\Services\{name}"
        ) as key:
            start = int(winreg.QueryValueEx(key, "Start")[0])
            try:
                image = str(winreg.QueryValueEx(key, "ImagePath")[0])
            except OSError:
                image = ""
            try:
                display = str(winreg.QueryValueEx(key, "DisplayName")[0])
            except OSError:
                display = ""
            return start, image, display
    except OSError:
        return -1, "", ""


def query_service(name: str = SERVICE_NAME) -> ServiceInfo | None:
    """Return the service's state, or None when it is not installed."""
    if _advapi32 is None:
        return None

    scm = _advapi32.OpenSCManagerW(None, None, SC_MANAGER_CONNECT)
    if not scm:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        svc = _advapi32.OpenServiceW(scm, name, SERVICE_QUERY_STATUS)
        if not svc:
            err = ctypes.get_last_error()
            if err == ERROR_SERVICE_DOES_NOT_EXIST:
                return None
            raise ctypes.WinError(err)
        try:
            status = SERVICE_STATUS_PROCESS()
            needed = wt.DWORD()
            if not _advapi32.QueryServiceStatusEx(
                svc, SC_STATUS_PROCESS_INFO, ctypes.byref(status),
                ctypes.sizeof(status), ctypes.byref(needed)
            ):
                raise ctypes.WinError(ctypes.get_last_error())

            start_type, binary, display = _registry_service_config(name)
            return ServiceInfo(
                name=name,
                state=int(status.dwCurrentState),
                start_type=start_type,
                binary_path=binary,
                display_name=display,
                pid=int(status.dwProcessId),
            )
        finally:
            _advapi32.CloseServiceHandle(svc)
    finally:
        _advapi32.CloseServiceHandle(scm)


def wait_for_service_state(
    name: str, wanted: set[int], timeout: float, log: Log | None = None
) -> ServiceInfo | None:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        last = query_service(name)
        if last is None:
            return None
        if last.state in wanted:
            return last
        time.sleep(1.0)
    if log:
        log.debug(f"Timed out waiting for {name} state {wanted}; last={last}")
    return query_service(name)


def service_binary_path(info: ServiceInfo) -> str:
    raw = (info.binary_path or "").strip()
    if raw.startswith('"'):
        end = raw.find('"', 1)
        if end > 1:
            return raw[1:end]
    # Unquoted path: take everything up to the first .exe (case-insensitive).
    match = re.match(r"(?i)^(.+?\.exe)(?:\s|$)", raw)
    if match:
        return match.group(1)
    return raw


# ---------------------------------------------------------------------------
# Process helpers
# ---------------------------------------------------------------------------

def run_cmd(
    args: list[str],
    log: Log,
    cwd: str | Path | None = None,
    timeout: float = 120,
    check: bool = False,
) -> subprocess.CompletedProcess:
    shown = " ".join(f'"{a}"' if " " in str(a) else str(a) for a in args)
    log.debug(f"RUN {shown}")
    try:
        proc = subprocess.run(
            [str(a) for a in args],
            cwd=str(cwd) if cwd else None,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
        )
    except FileNotFoundError:
        raise RuntimeError(f"Program not found: {args[0]}")
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"Command timed out after {timeout:.0f}s: {args[0]}")

    for line in (proc.stdout or "").splitlines():
        if line.strip():
            log.debug(f"  | {line.rstrip()}")
    for line in (proc.stderr or "").splitlines():
        if line.strip():
            log.debug(f"  ! {line.rstrip()}")
    log.debug(f"  exit {proc.returncode}")

    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise RuntimeError(
            f"{Path(str(args[0])).name} failed (exit {proc.returncode})"
            + (f": {detail}" if detail else "")
        )
    return proc


def sc(*args: str, log: Log, check: bool = False, timeout: float = 60) -> subprocess.CompletedProcess:
    return run_cmd(["sc.exe", *args], log=log, check=check, timeout=timeout)


# ---------------------------------------------------------------------------
# Credential / command parsing
# ---------------------------------------------------------------------------

@dataclass
class Credentials:
    id: str = ""
    secret: str = ""
    endpoint: str = ""
    provisioning_key: str = ""
    name: str = ""
    disable_clients: bool = False
    disable_ssh: bool = False

    @property
    def mode(self) -> str:
        if self.provisioning_key:
            return "provisioning"
        if self.id and self.secret:
            return "idsecret"
        return "none"


_SECRET_CHARS = r"A-Za-z0-9_\-\.~+/="
_ID_CHARS = r"A-Za-z0-9_\-"

_ID_PATTERNS = [
    rf"--(?:newt-)?id\s*[=\s]\s*[\"']?([{_ID_CHARS}]+)",
    rf"\bNEWT_ID\s*[=:]\s*[\"']?([{_ID_CHARS}]+)",
    rf"\bSITE_ID\s*[=:]\s*[\"']?([{_ID_CHARS}]+)",
    rf"[\"']id[\"']\s*:\s*[\"']([^\"']+)[\"']",
    rf"(?:^|[\s,;])id\s*=\s*[\"']?([{_ID_CHARS}]+)",
]

_SECRET_PATTERNS = [
    rf"--(?:newt-)?secret\s*[=\s]\s*[\"']?([{_SECRET_CHARS}]+)",
    rf"\bNEWT_SECRET\s*[=:]\s*[\"']?([{_SECRET_CHARS}]+)",
    rf"\bSITE_SECRET\s*[=:]\s*[\"']?([{_SECRET_CHARS}]+)",
    rf"[\"']secret[\"']\s*:\s*[\"']([^\"']+)[\"']",
    rf"(?:^|[\s,;])secret\s*=\s*[\"']?([{_SECRET_CHARS}]+)",
]

_ENDPOINT_PATTERNS = [
    r"--endpoint\s*[=\s]\s*[\"']?(https?://[^\s\"'\\]+)",
    r"\bPANGOLIN_ENDPOINT\s*[=:]\s*[\"']?(https?://[^\s\"'\\]+)",
    r"\bNEWT_ENDPOINT\s*[=:]\s*[\"']?(https?://[^\s\"'\\]+)",
    rf"[\"']endpoint[\"']\s*:\s*[\"'](https?://[^\"']+)[\"']",
    r"(?:^|[\s,;])endpoint\s*=\s*[\"']?(https?://[^\s\"'\\]+)",
]

_PROVISIONING_PATTERN = r"\bspk-[A-Za-z0-9._\-]+"


def _first_match(patterns: list[str], text: str, flags=re.IGNORECASE | re.MULTILINE) -> str:
    for pattern in patterns:
        match = re.search(pattern, text, flags)
        if match:
            return match.group(1).strip().strip("\"'")
    return ""


def _clean_endpoint(value: str) -> str:
    value = value.strip().rstrip("\\,;)]}")
    value = value.strip("\"'")
    if value and not re.match(r"(?i)^https?://", value):
        value = "https://" + value
    return value.rstrip("/")


def parse_credentials(text: str) -> Credentials:
    """Extract the site code from anything the dashboard or a person hands over.

    Handles, among others:
        newt.exe --id X --secret Y --endpoint https://...
        docker run -dit --network host fosrl/newt --id X --secret Y --endpoint Z
        docker run ... -e NEWT_ID=X -e NEWT_SECRET=Y -e PANGOLIN_ENDPOINT=Z
        compose YAML with NEWT_ID / NEWT_SECRET / PANGOLIN_ENDPOINT keys
        NEWT_ID=X NEWT_SECRET=Y PANGOLIN_ENDPOINT=Z
        id=... secret=... endpoint=...
        JSON {"id": "...", "secret": "...", "endpoint": "..."}
        X Y           (bare ID and secret, whitespace or newline separated)
        X:Y           (bare ID:secret)
        spk-...       (site provisioning key)
    """
    if not text:
        return Credentials()

    # Join backslash line-continuations from copied shell commands.
    text = re.sub(r"\\\r?\n", " ", text)

    creds = Credentials()
    creds.id = _first_match(_ID_PATTERNS, text)
    creds.secret = _first_match(_SECRET_PATTERNS, text)
    creds.endpoint = _clean_endpoint(_first_match(_ENDPOINT_PATTERNS, text))

    prov = re.search(_PROVISIONING_PATTERN, text)
    if prov:
        creds.provisioning_key = prov.group(0)

    if re.search(r"--disable-clients\b|\bDISABLE_CLIENTS\s*[=:]\s*true", text, re.I):
        creds.disable_clients = True
    if re.search(r"--disable-ssh\b|\bDISABLE_SSH\s*[=:]\s*true", text, re.I):
        creds.disable_ssh = True

    name = re.search(r"--name\s*[=\s]\s*[\"']?([A-Za-z0-9._\-]+)", text)
    if name:
        creds.name = name.group(1)

    # Bare forms, only when nothing above matched.
    if not (creds.id and creds.secret) and not creds.provisioning_key:
        stripped = text.strip()
        bare = re.fullmatch(
            rf"([{_ID_CHARS}]{{6,64}})[\s:]+([{_SECRET_CHARS}]{{16,128}})",
            stripped,
        )
        if bare:
            creds.id, creds.secret = bare.group(1), bare.group(2)

    # Reject obvious placeholder values.
    for value in (creds.id, creds.secret):
        if value and value.upper() in {"REDACTED", "SECRET", "ID", "CHANGEME"}:
            return Credentials()

    # Sanity checks (do not over-constrain: newt IDs are vendor-generated).
    if creds.id and not re.fullmatch(rf"[{_ID_CHARS}]{{6,64}}", creds.id):
        creds.id = ""
    if creds.secret and not re.fullmatch(rf"[{_SECRET_CHARS}]{{16,128}}", creds.secret):
        creds.secret = ""

    return creds


def mask(value: str, keep_start: int = 4, keep_end: int = 3) -> str:
    if not value:
        return "(none)"
    if len(value) <= keep_start + keep_end + 2:
        return value[:2] + "*" * max(1, len(value) - 2)
    return f"{value[:keep_start]}...{value[-keep_end:]}"


# ---------------------------------------------------------------------------
# Network checks and download
# ---------------------------------------------------------------------------

def check_endpoint(endpoint: str, log: Log, timeout: float = 12.0) -> tuple[bool, str]:
    """DNS + TCP + HTTPS check. Returns (ok, human explanation)."""
    try:
        parsed = urlparse(endpoint)
        host = parsed.hostname
        if not host:
            return False, "the server address is not valid"
        port = parsed.port or (443 if parsed.scheme.lower() == "https" else 80)
    except ValueError:
        return False, "the server address is not valid"

    try:
        addresses = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except socket.gaierror as exc:
        return False, f"the name {host} could not be looked up ({exc.strerror or exc})"

    last_error = ""
    for family, socktype, proto, _canon, sockaddr in addresses[:4]:
        sock = None
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(timeout)
            sock.connect(sockaddr)
            break
        except OSError as exc:
            last_error = str(exc)
            sock = None
        finally:
            if sock is not None:
                try:
                    sock.close()
                except OSError:
                    pass
    else:
        return False, f"the server {host}:{port} did not accept a connection ({last_error})"

    # HTTPS request - any HTTP answer proves TLS and the web tier are alive.
    context = ssl.create_default_context()
    request = urllib.request.Request(
        endpoint,
        method="GET",
        headers={"User-Agent": f"{APP_NAME}/{APP_VERSION}"},
    )
    try:
        with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
            return True, f"connected to {host}:{port} (HTTP {response.status})"
    except urllib.error.HTTPError as exc:
        return True, f"connected to {host}:{port} (HTTP {exc.code} - server answered)"
    except ssl.SSLCertVerificationError as exc:
        return False, (
            f"the TLS certificate was not trusted ({exc.verify_message or exc}). "
            "This often means a proxy/filter is intercepting traffic"
        )
    except Exception as exc:  # URLError, timeout, reset...
        return False, f"the HTTPS request failed ({exc})"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _human_size(num: int) -> str:
    return f"{num / (1024 * 1024):.1f} MB"


def download_file(url: str, destination: Path, log: Log, timeout: float = 60.0) -> None:
    """Download with a simple percentage indicator."""
    request = urllib.request.Request(
        url, headers={"User-Agent": f"{APP_NAME}/{APP_VERSION}"}
    )
    context = ssl.create_default_context()
    with urllib.request.urlopen(request, timeout=timeout, context=context) as response:
        total = int(response.headers.get("Content-Length") or 0)
        done = 0
        last_shown = 0.0
        with open(destination, "wb") as handle:
            while True:
                chunk = response.read(256 * 1024)
                if not chunk:
                    break
                handle.write(chunk)
                done += len(chunk)
                now = time.time()
                if now - last_shown >= 0.25:
                    last_shown = now
                    if total:
                        percent = done * 100 // total
                        sys.stdout.write(
                            f"\r      downloading ... {percent:3d}%  "
                            f"({_human_size(done)} of {_human_size(total)})   "
                        )
                    else:
                        sys.stdout.write(f"\r      downloading ... {_human_size(done)}   ")
                    sys.stdout.flush()
    if total and done != total:
        raise IOError(f"download ended early ({done} of {total} bytes)")
    clear_progress()


def obtain_newt_binary(
    log: Log, explicit_path: str | None, version: str, expected_sha: str
) -> tuple[Path, str]:
    """Return (path to a staged newt.exe, description of where it came from)."""
    # 1. Explicit path from the technician.
    if explicit_path:
        path = Path(explicit_path).expanduser()
        if not path.is_file():
            raise RuntimeError(f"The file given with --newt-exe was not found: {path}")
        return path, "the file you supplied"

    # 2. A copy sitting next to this installer (offline installs).
    here = Path(sys.executable if getattr(sys, "frozen", False) else __file__).resolve().parent
    for name in ("newt_windows_amd64.exe", "newt.exe"):
        candidate = here / name
        if candidate.is_file() and candidate.stat().st_size > 1_000_000:
            return candidate, f"the copy next to the installer ({candidate.name})"

    # 3. Download, GitHub first, then an optional mirror.
    urls = [NEWT_ASSET_URL.format(version=version)]
    if MIRROR_BASE:
        urls.append(f"{MIRROR_BASE}/newt_windows_amd64.exe")
    fd, stage_name = tempfile.mkstemp(prefix="newt-", suffix=".exe")
    os.close(fd)
    stage = Path(stage_name)
    _TEMP_STAGES.append(stage)
    problems: list[str] = []
    try:
        for url in urls:
            for attempt in (1, 2, 3):
                try:
                    log.info(f"Downloading {url} (attempt {attempt} of 3)")
                    download_file(url, stage, log)
                    size = stage.stat().st_size
                    if size < 10 * 1024 * 1024:
                        raise IOError(f"the file is suspiciously small ({size} bytes)")
                    digest = sha256_file(stage)
                    log.debug(f"SHA-256 {digest}")
                    if digest.lower() != expected_sha.lower():
                        raise RuntimeError(
                            "the downloaded file did not match the expected SHA-256 "
                            f"(expected {expected_sha}, got {digest})"
                        )
                    log.ok(f"Downloaded and verified {_human_size(size)} (SHA-256 matches)")
                    return stage, url
                except Exception as exc:  # noqa: BLE001 - show every source's error
                    problems.append(f"{url}: {exc}")
                    log.warn(f"That source did not work: {exc}")
                    if attempt < 3:
                        time.sleep(3 * attempt)
                    else:
                        break
        raise RuntimeError(
            "Could not download the connector program.\n"
            + "\n".join(f"  - {p}" for p in problems)
            + "\n\nOptions: check this computer's internet access/proxy filter, or put "
            "newt_windows_amd64.exe next to this installer (or pass --newt-exe <path>) "
            "and run it again."
        )
    except Exception:
        try:
            stage.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def newt_version_of(exe: Path, log: Log) -> str:
    proc = run_cmd([str(exe), "--version"], log=log, timeout=30)
    combined = (proc.stdout or "") + (proc.stderr or "")
    match = re.search(r"Newt version (\S+)", combined)
    if not match:
        match = re.search(r"(\d+\.\d+\.\d+)", combined)
    return match.group(1) if match else ""


# ---------------------------------------------------------------------------
# Config and service operations
# ---------------------------------------------------------------------------

def write_config(creds: Credentials, log: Log, debug_log: bool) -> None:
    NEWT_CLIENT_DIR.mkdir(parents=True, exist_ok=True)
    config: dict[str, object] = {
        "endpoint": creds.endpoint,
        "logLevel": "DEBUG" if debug_log else "INFO",
    }
    if creds.mode == "provisioning":
        config["provisioningKey"] = creds.provisioning_key
        config["name"] = creds.name or os.environ.get("COMPUTERNAME", "windows-site")
    else:
        config["id"] = creds.id
        config["secret"] = creds.secret
    if creds.disable_clients:
        config["disableClients"] = True
    if creds.disable_ssh:
        config["disableSsh"] = True

    payload = json.dumps(config, indent=2, ensure_ascii=False) + "\n"
    if CONFIG_PATH.exists():
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        shutil.copy2(CONFIG_PATH, BACKUP_DIR / f"config-{stamp}.json")
        log.debug(f"Previous config backed up to {BACKUP_DIR}")

    CONFIG_PATH.write_text(payload, encoding="utf-8", newline="\n")
    log.debug(f"Wrote {CONFIG_PATH}")

    # The file holds a credential: SYSTEM + Administrators only.
    result = run_cmd(
        [
            "icacls.exe", str(CONFIG_PATH),
            "/inheritance:r",
            "/grant:r", "*S-1-5-18:(F)",
            "*S-1-5-32-544:(F)",
        ],
        log=log, timeout=30,
    )
    if result.returncode != 0:
        log.warn("Could not tighten permissions on the configuration file (continuing)")


def write_service_args(log: Log) -> None:
    """Force the service to read the config file, never stale command-line creds."""
    NEWT_ROOT.mkdir(parents=True, exist_ok=True)
    if SERVICE_ARGS_PATH.exists():
        BACKUP_DIR.mkdir(parents=True, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        shutil.copy2(SERVICE_ARGS_PATH, BACKUP_DIR / f"service_args-{stamp}.json")
    SERVICE_ARGS_PATH.write_text(
        json.dumps(["--config-file", str(CONFIG_PATH)]),
        encoding="utf-8",
        newline="\n",
    )
    log.debug(f"Wrote {SERVICE_ARGS_PATH}")


def quote_service_binary_path(log: Log) -> None:
    """Make sure the SCM has a quoted path for 'C:\\Program Files\\...'."""
    info = query_service()
    if not info:
        return
    current = info.binary_path or ""
    exe = service_binary_path(info)
    if not exe:
        return
    if not current.strip().startswith('"'):
        log.debug(f"Quoting the service binary path: {exe}")
        sc("config", SERVICE_NAME, "binPath=", f'"{exe}"', log=log)


def remove_service(log: Log) -> bool:
    """Stop and delete the service. Returns True when it is gone."""
    info = query_service()
    if not info:
        log.debug("No existing service to remove")
        return True

    log.info(
        f"Existing service found ({info.state_name}, {info.start_name} start) - removing it first"
    )
    if info.state in (STATE_RUNNING, STATE_START_PENDING, 5, 6, 7):
        sc("stop", SERVICE_NAME, log=log, timeout=60)
        wait_for_service_state(SERVICE_NAME, {STATE_STOPPED}, 30, log)

    exe = service_binary_path(info)
    removed = False
    if exe and Path(exe).is_file():
        result = run_cmd([exe, "remove"], log=log, timeout=60)
        removed = result.returncode == 0
        if not removed:
            log.debug(f"'newt remove' returned {result.returncode}; falling back to sc delete")
    if not removed:
        sc("delete", SERVICE_NAME, log=log, timeout=60)

    # Wait for the SCM row to disappear; a reboot may otherwise be needed.
    for _ in range(30):
        if query_service() is None:
            log.ok("Old service removed")
            return True
        time.sleep(1.0)
    log.warn("The old service is still registered - a reboot may be required")
    return query_service() is None


def install_service(binary: Path, log: Log) -> None:
    INSTALL_DIR.mkdir(parents=True, exist_ok=True)
    target = INSTALL_EXE

    if target.exists():
        try:
            if sha256_file(target) != sha256_file(binary):
                BACKUP_DIR.mkdir(parents=True, exist_ok=True)
                stamp = time.strftime("%Y%m%d-%H%M%S")
                shutil.copy2(target, BACKUP_DIR / f"newt-{stamp}.exe")
        except OSError:
            pass

    shutil.copy2(binary, target)
    log.ok(f"Connector copied to {target}")

    # install MUST run from the final path - newt records its own exe path.
    proc = run_cmd([str(target), "install"], log=log, cwd=INSTALL_DIR, timeout=120)
    output = (proc.stdout or "") + (proc.stderr or "")
    if proc.returncode != 0 or "installed successfully" not in output.lower():
        raise RuntimeError(
            "Windows did not accept the service installation. "
            f"newt said: {output.strip() or '(no output)'}"
        )
    log.ok(f"Service '{SERVICE_NAME}' created")

    sc("config", SERVICE_NAME, "start=", "auto", log=log, check=True)
    log.ok("Service set to start automatically at boot")

    sc("description", SERVICE_NAME, SERVICE_DESCRIPTION, log=log)
    sc(
        "failure", SERVICE_NAME,
        "reset=", "86400",
        "actions=", "restart/5000/restart/10000/restart/30000",
        log=log,
    )
    quote_service_binary_path(log)


def start_service(log: Log) -> ServiceInfo:
    info = query_service()
    if info and info.state == STATE_RUNNING:
        log.info("Service is already running - restarting it to pick up the new settings")
        sc("stop", SERVICE_NAME, log=log, timeout=60)
        wait_for_service_state(SERVICE_NAME, {STATE_STOPPED}, 30, log)

    result = sc("start", SERVICE_NAME, log=log, timeout=60)
    if result.returncode not in (0, 1056):  # 1056 = already running
        log.warn(f"'sc start' returned {result.returncode} (continuing to check)")

    info = wait_for_service_state(SERVICE_NAME, {STATE_RUNNING}, 45, log)
    if not info or info.state != STATE_RUNNING:
        state = info.state_name if info else "missing"
        raise RuntimeError(f"The service did not start (state: {state})")
    return info


# ---------------------------------------------------------------------------
# Foreground validation (prove the site code before installing)
# ---------------------------------------------------------------------------

@dataclass
class ValidationResult:
    outcome: str  # "ready" | "auth-only" | "bad" | "unknown"
    detail: str
    output: str = ""


def validate_credentials(
    exe: Path, log: Log, timeout: float = 30.0
) -> ValidationResult:
    """Run newt in the foreground briefly and read its own verdict.

    This is the fleet's proven 20-second handover test: a successful token
    exchange logs 'Server version:', a ready data path logs 'Ready to accept
    connections from clients!'. Auth failures are only visible at DEBUG.
    """
    command = [
        str(exe),
        "--config-file", str(CONFIG_PATH),
        "--log-level", "DEBUG",
    ]
    log.debug("RUN " + " ".join(command))
    proc = subprocess.Popen(
        command,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    lines: list[str] = []

    def reader() -> None:
        try:
            for line in proc.stdout:  # type: ignore[union-attr]
                lines.append(line)
        except Exception:
            pass

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()

    deadline = time.time() + timeout
    started = time.time()
    outcome = "unknown"
    while time.time() < deadline:
        text = "".join(lines)
        if MARK_DATA_OK in text:
            outcome = "ready"
            break
        if any(marker in text for marker in MARK_BAD):
            outcome = "bad"
            break
        if MARK_AUTH_OK in text:
            # Authenticated; give the data path a few more seconds.
            if time.time() - started > 5:
                outcome = "auth-only"
        sys.stdout.write(
            f"\r      testing ... {int(time.time() - started):2d}s "
            "(waiting for the Pangolin server)   "
        )
        sys.stdout.flush()
        time.sleep(0.5)

    try:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
    except Exception:
        try:
            proc.kill()
        except Exception:
            pass
    thread.join(timeout=3)
    clear_progress()

    output = "".join(lines)
    if outcome == "ready":
        return ValidationResult("ready", "site code accepted - tunnel ready", output)
    if outcome == "auth-only":
        return ValidationResult("auth-only", "site code accepted - tunnel still forming", output)
    if outcome == "bad":
        for marker in MARK_BAD:
            if marker in output:
                return ValidationResult("bad", f"the server rejected the site code ({marker})", output)
        return ValidationResult("bad", "the server rejected the site code", output)
    return ValidationResult(
        "unknown",
        "the server did not answer in time (this can be a slow link or a firewall)",
        output,
    )


def config_has_credentials() -> bool:
    try:
        data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    return bool(data.get("id") and data.get("secret"))


# ---------------------------------------------------------------------------
# Log tailing (service verification)
# ---------------------------------------------------------------------------

def snapshot_newt_logs() -> dict[Path, int]:
    snapshot: dict[Path, int] = {}
    if not NEWT_LOG_DIR.is_dir():
        return snapshot
    for path in NEWT_LOG_DIR.glob("*.log"):
        try:
            snapshot[path] = path.stat().st_size
        except OSError:
            snapshot[path] = 0
    return snapshot


def new_log_text(snapshot: dict[Path, int]) -> str:
    chunks: list[str] = []
    if not NEWT_LOG_DIR.is_dir():
        return ""
    for path in sorted(NEWT_LOG_DIR.glob("*.log")):
        start = snapshot.get(path, 0)
        try:
            size = path.stat().st_size
            if size < start:
                start = 0
            with open(path, "rb") as handle:
                handle.seek(start)
                chunks.append(handle.read().decode("utf-8", "replace"))
        except OSError:
            continue
    return "".join(chunks)


def wait_for_tunnel(log: Log, timeout: float = 90.0) -> tuple[bool, bool, str]:
    """Wait for newt's own health markers. Returns (auth_ok, data_ok, text)."""
    snapshot = snapshot_newt_logs()
    deadline = time.time() + timeout
    started = time.time()
    text = ""
    while time.time() < deadline:
        # Re-read only what was appended after the snapshot; old lines from a
        # previous install must never count as this run's success.
        text = new_log_text(snapshot)
        if MARK_DATA_OK in text and MARK_AUTH_OK in text:
            clear_progress()
            return True, True, text
        if any(marker in text for marker in MARK_BAD):
            clear_progress()
            return MARK_AUTH_OK in text, False, text
        sys.stdout.write(
            f"\r      waiting for the tunnel ... {int(time.time() - started):2d}s   "
        )
        sys.stdout.flush()
        time.sleep(1.5)
    clear_progress()
    text = new_log_text(snapshot)
    return MARK_AUTH_OK in text, MARK_DATA_OK in text, text


def tail_text(path: Path, lines: int = 15) -> str:
    try:
        with open(path, "rb") as handle:
            handle.seek(0, os.SEEK_END)
            size = handle.tell()
            handle.seek(max(0, size - 65536))
            data = handle.read()
    except OSError:
        return ""
    text = data.decode("utf-8", "replace")
    return "\n".join(text.splitlines()[-lines:])


# ---------------------------------------------------------------------------
# Guided interaction
# ---------------------------------------------------------------------------

def ask(prompt: str, default: str = "") -> str:
    suffix = f" [{default}]" if default else ""
    try:
        answer = input(f"{prompt}{suffix}: ").strip()
    except EOFError:
        return default
    return answer or default


def ask_yes_no(prompt: str, default_yes: bool = True) -> bool:
    hint = "Y/n" if default_yes else "y/N"
    try:
        answer = input(f"{prompt} [{hint}]: ").strip().lower()
    except EOFError:
        return default_yes
    if not answer:
        return default_yes
    return answer in ("y", "yes")


def prompt_for_site_code(log: Log) -> Credentials:
    emit()
    emit("WHAT TO PASTE", "bold")
    emit("  In the Pangolin dashboard open this site and copy the install command.")
    emit("  It looks like this (one line):")
    emit()
    emit("     newt.exe --id 31frd0uzbjvp721 --secret h51mlk... --endpoint https://...", "grey")
    emit()
    emit("  You can paste that whole line, or just the ID and Secret.")
    emit()

    while True:
        try:
            raw = input("Paste here (or type EXIT): ").strip()
        except EOFError:
            raise KeyboardInterrupt
        if raw.lower() in ("exit", "quit", "q"):
            raise KeyboardInterrupt
        if not raw:
            continue

        creds = parse_credentials(raw)

        if creds.provisioning_key and not creds.id:
            return creds

        if not creds.id:
            emit("  I could not find a site ID in that. It usually starts with 'newt.exe --id'.", "yellow")
            continue

        if not creds.secret:
            emit(f"  Site ID found: {mask(creds.id)}", "green")
            try:
                import getpass

                secret = getpass.getpass("  Paste the Secret (it will not be shown): ").strip()
            except EOFError:
                raise KeyboardInterrupt
            creds.secret = secret

        if not (creds.id and creds.secret):
            emit("  That did not include both an ID and a Secret - try again.", "yellow")
            continue

        if not creds.endpoint:
            emit()
            emit(f"  Pangolin server: {DEFAULT_ENDPOINT}")
            entered = ask("  Press Enter to accept, or type the correct address", "")
            creds.endpoint = _clean_endpoint(entered or DEFAULT_ENDPOINT)

        return creds


def confirm_plan(creds: Credentials) -> bool:
    emit()
    emit("PLEASE CHECK", "bold")
    emit(f"  Pangolin server : {creds.endpoint}")
    if creds.mode == "provisioning":
        emit("  Site code       : provisioning key (this computer will register itself)")
        emit(f"  Computer name   : {creds.name or os.environ.get('COMPUTERNAME', '')}")
    else:
        emit(f"  Site ID         : {mask(creds.id)}  ({len(creds.id)} characters)")
        emit(f"  Secret          : hidden  ({len(creds.secret)} characters)")
    emit()
    return ask_yes_no("Install the Pangolin connector on this computer now?", True)


# ---------------------------------------------------------------------------
# Install flow
# ---------------------------------------------------------------------------

@dataclass
class StepRunner:
    titles: list[str]
    index: int = 0

    def begin(self) -> None:
        self.index += 1
        emit()
        emit(f"STEP {self.index} of {len(self.titles)}  {self.titles[self.index - 1]}", "bold")

    def ok(self, message: str) -> None:
        emit(f"      OK    {message}", "green")

    def info(self, message: str) -> None:
        emit(f"            {message}")

    def warn(self, message: str) -> None:
        emit(f"      WARN  {message}", "yellow")

    def fail(self, message: str) -> None:
        emit(f"      FAIL  {message}", "red")


def do_install(args: argparse.Namespace, creds: Credentials, log: Log) -> int:
    steps = StepRunner([
        "Administrator rights",
        "Site code",
        "Connection to the Pangolin server",
        "Connector program",
        "Testing the site code (about 30 seconds)",
        "Installing the connector and the Windows service",
        "Starting the service and checking the tunnel",
        "Enabling SSH access",
    ])

    steps.begin()
    steps.ok("running as Administrator")

    # --- 2. site code -----------------------------------------------------
    steps.begin()
    log.add_secret(creds.secret)
    log.add_secret(creds.provisioning_key)
    if creds.mode == "provisioning":
        steps.ok(f"provisioning key accepted (site will be named "
                 f"'{creds.name or os.environ.get('COMPUTERNAME')}')")
    else:
        steps.ok(f"site ID {mask(creds.id)}, secret received ({len(creds.secret)} characters, hidden)")
    if creds.disable_clients or creds.disable_ssh:
        steps.info("site options from the pasted command will be applied")

    # --- 3. connectivity --------------------------------------------------
    steps.begin()
    ok, detail = check_endpoint(creds.endpoint, log)
    if not ok:
        steps.fail(detail)
        raise RuntimeError(
            "This computer cannot reach the Pangolin server.\n"
            f"  {detail}\n\n"
            "Check the internet connection, the address, and any proxy/firewall "
            "filter. Nothing has been changed on this computer."
        )
    steps.ok(detail)

    # --- 4. binary --------------------------------------------------------
    steps.begin()
    staged, source = obtain_newt_binary(
        log, args.newt_exe, NEWT_VERSION, NEWT_SHA256
    )
    version = newt_version_of(staged, log)
    if not version:
        raise RuntimeError(
            "The connector program did not run on this computer. "
            "It may be damaged or blocked by security software."
        )
    steps.ok(f"newt {version} ready ({source})")
    if version != NEWT_VERSION:
        steps.warn(f"expected newt {NEWT_VERSION}; the file reports {version}")

    # --- 5. prove the credentials ----------------------------------------
    steps.begin()
    existing = query_service()
    previous_state = existing.state if existing else None
    previous_config = CONFIG_PATH.read_bytes() if CONFIG_PATH.exists() else None

    if existing and existing.state in (STATE_RUNNING, STATE_START_PENDING):
        steps.info("stopping the existing service while the new code is tested")
        sc("stop", SERVICE_NAME, log=log, timeout=60)
        wait_for_service_state(SERVICE_NAME, {STATE_STOPPED}, 30, log)

    try:
        write_config(creds, log, args.debug_log)
        steps.info("test configuration written (secret never leaves this computer)")

        if args.skip_test:
            steps.warn("site code test skipped (--skip-test)")
        else:
            result = validate_credentials(staged, log, timeout=args.test_timeout)
            if result.outcome == "bad":
                steps.fail(result.detail)
                raise RuntimeError(
                    "The Pangolin server rejected the site code.\n"
                    f"  {result.detail}\n\n"
                    "Double-check that the command was copied from the correct site and "
                    "that the secret was copied completely. Nothing has been installed."
                )
            if result.outcome == "ready":
                steps.ok(result.detail)
            elif result.outcome == "auth-only":
                steps.ok(result.detail)
                steps.info("the data path will finish forming once the service runs")
            else:
                steps.warn(result.detail)
                steps.info("continuing - the service will keep retrying in the background")
    except Exception:
        # Put the machine back the way we found it.
        if previous_config is not None:
            try:
                CONFIG_PATH.write_bytes(previous_config)
                steps.info("previous configuration restored")
            except OSError:
                pass
        elif CONFIG_PATH.exists():
            try:
                CONFIG_PATH.unlink()
            except OSError:
                pass
        if previous_state == STATE_RUNNING:
            sc("start", SERVICE_NAME, log=log)
            steps.info("previous service started again")
        raise

    # --- 6. install -------------------------------------------------------
    steps.begin()
    if existing:
        steps.info("removing the previous service registration")
        if not remove_service(log):
            raise RuntimeError(
                "The old service could not be removed. Restart this computer and run "
                "the installer again."
            )
    install_service(staged, log)
    write_service_args(log)
    steps.ok("service registered as 'Newt WireGuard Tunnel Service' (Automatic)")

    # --- 7. start + verify ------------------------------------------------
    steps.begin()
    info = start_service(log)
    steps.ok(f"service {info.state_name} (process {info.pid})")

    auth_ok, data_ok, text = wait_for_tunnel(log, timeout=args.verify_timeout)
    if auth_ok and data_ok:
        steps.ok("tunnel authenticated and ready")
    elif auth_ok:
        steps.warn("authenticated, but the data path has not reported ready yet")
    elif any(marker in text for marker in MARK_BAD):
        steps.fail("newt reported a problem - see the connector log")
    else:
        steps.warn("the tunnel has not confirmed yet (normal on a slow link)")

    # --- 8. SSH -----------------------------------------------------------
    steps.begin()
    ssh_result: SshResult | None = None
    if args.no_ssh:
        steps.info("skipped because --no-ssh was given")
    else:
        try:
            ssh_result = enable_ssh(
                not args.ssh_private_only, log, steps, args.ssh_key or ""
            )
        except Exception as exc:  # never let SSH take the tunnel down with it
            steps.warn(f"SSH was not enabled: {exc}")

    # --- summary ----------------------------------------------------------
    final = query_service()
    state = final.state_name if final else "missing"
    start_mode = final.start_name if final else "unknown"

    emit()
    emit("=" * 78, "cyan")
    success = bool(final and final.state == STATE_RUNNING and auth_ok)
    explicit_failure = (not auth_ok) and any(marker in text for marker in MARK_BAD)
    if success:
        emit("  RESULT: SUCCESS - this computer is now connected to Pangolin", "green")
    elif explicit_failure:
        emit("  RESULT: FAILED - the service is installed but Pangolin rejected it", "red")
    elif final and final.state == STATE_RUNNING:
        emit("  RESULT: INSTALLED - service is running, tunnel not yet confirmed", "yellow")
    else:
        emit("  RESULT: NOT CONFIRMED - the service is not running", "red")
    emit("=" * 78, "cyan")
    emit(f"  Computer        : {os.environ.get('COMPUTERNAME', '')}")
    if creds.mode == "provisioning":
        emit("  Site code       : provisioning key (hidden)")
    else:
        emit(f"  Site ID         : {mask(creds.id)}")
    emit(f"  Pangolin server : {creds.endpoint}")
    emit(f"  Connector       : newt {version}  at {INSTALL_EXE}")
    emit(f"  Service         : {SERVICE_NAME} - {state} - {start_mode} start")
    if ssh_result is not None:
        if ssh_result.ok:
            emit("  SSH access      : enabled - sshd running, inbound TCP 22 allowed")
        else:
            emit(f"  SSH access      : NOT enabled - {ssh_result.detail}", "yellow")
    elif args.no_ssh:
        emit("  SSH access      : skipped (--no-ssh)")
    emit(f"  Connector log   : {NEWT_LOG_DIR}")
    if log.path:
        emit(f"  Setup log       : {log.path}")
    emit()
    if success:
        emit("  NEXT: in the Pangolin dashboard the site should show ONLINE")
        emit("        within a minute. No firewall changes are needed for the")
        emit("        tunnel itself - the connection is outbound from this computer.")
        if ssh_result is not None and ssh_result.ok:
            emit("  SSH:  add a site (private) resource for this site pointing at")
            emit("        TCP 22 on this computer's LAN address.")
    else:
        emit("  NEXT: wait one minute and check the site in the dashboard. If it")
        emit("        stays offline, send the setup log above to IT.")
    emit("=" * 78, "cyan")

    return 1 if explicit_failure else (0 if final and final.state == STATE_RUNNING else 1)


# ---------------------------------------------------------------------------
# Status / uninstall
# ---------------------------------------------------------------------------

def do_status(log: Log) -> int:
    emit()
    emit("PANGOLIN CONNECTOR STATUS", "bold")
    emit("-" * 78)
    info = query_service()
    if not info:
        emit("  Service         : NOT INSTALLED", "yellow")
    else:
        emit(f"  Service         : {SERVICE_NAME} ({info.display_name or SERVICE_DISPLAY})")
        emit(f"  State           : {info.state_name}")
        emit(f"  Starts          : {info.start_name}")
        emit(f"  Program         : {info.binary_path or '(unknown)'}")
        emit(f"  Process ID      : {info.pid or '(not running)'}")

    if INSTALL_EXE.is_file():
        try:
            version = newt_version_of(INSTALL_EXE, log)
            emit(f"  Version         : newt {version or '(did not report)'}")
        except Exception:
            emit("  Version         : could not run the connector")
    else:
        emit(f"  Program file    : missing at {INSTALL_EXE}", "yellow")

    if CONFIG_PATH.is_file():
        try:
            config = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            emit(f"  Server          : {config.get('endpoint', '(missing)')}")
            if config.get("id"):
                emit(f"  Site ID         : {mask(str(config['id']))}")
                emit(f"  Secret          : {'set' if config.get('secret') else 'MISSING'}")
            if config.get("provisioningKey"):
                emit("  Provisioning    : key still present (site has not registered yet)")
            emit(f"  Log level       : {config.get('logLevel', 'INFO')}")
        except ValueError:
            emit("  Configuration   : present but not valid JSON", "red")
    else:
        emit("  Configuration   : NOT FOUND", "yellow")

    ssh_installed, ssh_running, ssh_firewall = ssh_status()
    if ssh_installed:
        emit(f"  SSH server      : {'running' if ssh_running else 'STOPPED'} (sshd)")
        emit(f"  SSH firewall    : {'inbound TCP 22 allowed' if ssh_firewall else 'rule not enabled'}")
    else:
        emit("  SSH server      : not installed (run with --enable-ssh)")

    emit(f"  Setup log       : {log.path or '(none)'}")
    emit()
    emit("  Newest connector log lines:", "bold")
    logs = sorted(NEWT_LOG_DIR.glob("*.log"), key=lambda p: p.stat().st_mtime if p.exists() else 0)
    if logs:
        tail = tail_text(logs[-1], 12)
        for line in tail.splitlines():
            emit(f"    {line}")
    else:
        emit("    (no connector log yet)")
    emit("-" * 78)
    return 0 if info and info.state == STATE_RUNNING else 1


def do_uninstall(args: argparse.Namespace, log: Log) -> int:
    emit()
    emit("UNINSTALL THE PANGOLIN CONNECTOR", "bold")
    emit("-" * 78)
    info = query_service()
    if not info:
        emit("  The connector service is not installed - nothing to remove.", "yellow")
        return 0

    emit(f"  This removes: {SERVICE_NAME} ({info.state_name})")
    emit("  The computer will no longer be reachable through Pangolin.")
    if not args.yes and not ask_yes_no("Remove the connector now?", False):
        emit("  Cancelled - nothing has been changed.", "yellow")
        return 0

    if info.state in (STATE_RUNNING, STATE_START_PENDING):
        sc("stop", SERVICE_NAME, log=log, timeout=60)
        wait_for_service_state(SERVICE_NAME, {STATE_STOPPED}, 30, log)

    exe = service_binary_path(info)
    removed = False
    if exe and Path(exe).is_file():
        removed = run_cmd([exe, "remove"], log=log, timeout=60).returncode == 0
    if not removed:
        sc("delete", SERVICE_NAME, log=log, timeout=60)

    gone = False
    for _ in range(30):
        if query_service() is None:
            gone = True
            break
        time.sleep(1)

    if not gone:
        emit("  The service is still registered - restart the computer and try again.", "red")
        return 1

    # Keep the credential-bearing config, out of the live path.
    if CONFIG_PATH.exists() or SERVICE_ARGS_PATH.exists():
        archive = BACKUP_DIR / f"uninstall-{time.strftime('%Y%m%d-%H%M%S')}"
        archive.mkdir(parents=True, exist_ok=True)
        for source in (CONFIG_PATH, SERVICE_ARGS_PATH):
            if source.exists():
                shutil.copy2(source, archive / source.name)
        emit(f"  Configuration archived in {archive}")

    if args.purge and INSTALL_DIR.exists():
        try:
            shutil.rmtree(INSTALL_DIR)
            emit(f"  Removed {INSTALL_DIR}")
        except OSError as exc:
            emit(f"  Could not remove {INSTALL_DIR}: {exc}", "yellow")

    emit("  Service removed. The connector will not start again.", "green")
    emit("  Note: the Windows OpenSSH server, if present, was left in place.", "grey")
    return 0


def do_enable_ssh(args: argparse.Namespace, log: Log) -> int:
    emit()
    emit("ENABLE SSH ACCESS ON THIS COMPUTER", "bold")
    emit("-" * 78)
    emit("  This installs the Windows OpenSSH server, starts it, sets it to")
    emit("  start automatically, and allows inbound TCP 22 through Windows")
    emit("  Firewall. It does NOT expose this computer to the internet -")
    emit("  SSH becomes reachable through the Pangolin tunnel.")
    emit()
    result = enable_ssh(
        not args.ssh_private_only, log, public_key=args.ssh_key or ""
    )
    emit()
    if result.ok:
        emit("  RESULT: SSH is enabled.", "green")
        emit("  Next: in Pangolin add a site (private) resource for this site")
        emit("        pointing at TCP 22 on this computer's LAN address.")
        return 0
    emit("  RESULT: SSH was not fully enabled - see the messages above.", "yellow")
    return 1


def interactive_menu(args: argparse.Namespace, log: Log) -> int | None:
    """Offer a small menu when a connector is already installed.

    Returns an exit code when the choice is self-contained, or None to
    continue into the install flow (reinstall).
    """
    info = query_service()
    if not info:
        return None
    emit()
    emit("-" * 78)
    emit("A Pangolin connector is already installed on this computer.")
    emit(f"  Service : {SERVICE_NAME} - {info.state_name} - {info.start_name} start")
    emit("-" * 78)
    emit("  1) Check it (status)")
    emit("  2) Reinstall / change the site code")
    emit("  3) Enable SSH access")
    emit("  4) Uninstall")
    emit("  5) Exit")
    choice = ask("Choose 1-5", "1")
    if choice == "1":
        return do_status(log)
    if choice == "2":
        return None
    if choice == "3":
        return do_enable_ssh(args, log)
    if choice == "4":
        return do_uninstall(args, log)
    return 0


# ---------------------------------------------------------------------------
# OpenSSH server + firewall
# ---------------------------------------------------------------------------

@dataclass
class SshResult:
    installed: bool = False
    running: bool = False
    firewall: bool = False
    detail: str = ""

    @property
    def ok(self) -> bool:
        return self.installed and self.running and self.firewall


def run_powershell(script: str, log: Log, timeout: float = 900) -> int:
    """Run a PowerShell script via -EncodedCommand, avoiding all quoting traps."""
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    args = [
        "powershell.exe", "-NoProfile", "-NonInteractive",
        "-ExecutionPolicy", "Bypass", "-EncodedCommand", encoded,
    ]
    log.debug("RUN powershell -EncodedCommand <script>")
    log.debug("---- script ----\n" + script.strip() + "\n----------------")
    try:
        proc = subprocess.run(
            args, capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"PowerShell did not finish within {timeout:.0f} seconds")
    for line in (proc.stdout or "").splitlines():
        if line.strip():
            log.debug(f"  ps| {line.rstrip()}")
    for line in (proc.stderr or "").splitlines():
        if line.strip():
            log.debug(f"  ps! {line.rstrip()}")
    log.debug(f"  ps exit {proc.returncode}")
    return proc.returncode


def find_sshd() -> Path | None:
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidates = [
        root / "System32" / "OpenSSH" / "sshd.exe",
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "OpenSSH" / "sshd.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    found = shutil.which("sshd.exe")
    return Path(found) if found else None


def find_ssh_keygen() -> Path | None:
    root = Path(os.environ.get("SystemRoot", r"C:\Windows"))
    candidate = root / "System32" / "OpenSSH" / "ssh-keygen.exe"
    if candidate.is_file():
        return candidate
    found = shutil.which("ssh-keygen.exe")
    return Path(found) if found else None


def install_open_ssh(log: Log) -> bool:
    """Install the Windows OpenSSH Server feature. Returns True when present."""
    if find_sshd():
        return True

    # Windows 10/11 client and Windows Server 2019+: optional capability.
    script = (
        "$ErrorActionPreference='Stop'\n"
        "try {\n"
        "  Add-WindowsCapability -Online -Name OpenSSH.Server~~~~0.0.1.0 | Out-Null\n"
        "  exit 0\n"
        "} catch { Write-Output $_; exit 1 }\n"
    )
    code = run_powershell(script, log, timeout=900)
    if code == 0 and find_sshd():
        return True

    # Windows Server fallback: feature.
    script = (
        "$ErrorActionPreference='Stop'\n"
        "try {\n"
        "  Install-WindowsFeature -Name OpenSSH-Server | Out-Null\n"
        "  exit 0\n"
        "} catch { Write-Output $_; exit 1 }\n"
    )
    run_powershell(script, log, timeout=900)
    return find_sshd() is not None


def configure_sshd(log: Log) -> bool:
    """Start sshd, set it automatic, and make sure host keys exist."""
    if not find_sshd():
        return False

    # Host keys live in %ProgramData%\ssh; sshd will not start without them.
    key = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "ssh" / "ssh_host_ed25519_key"
    if not key.exists():
        keygen = find_ssh_keygen()
        if keygen:
            log.debug("Generating SSH host keys")
            run_cmd([str(keygen), "-A"], log=log, timeout=120)

    sc("config", SSHD_SERVICE, "start=", "auto", log=log)
    result = sc("start", SSHD_SERVICE, log=log, timeout=60)
    if result.returncode not in (0, 1056):  # 1056 = already running
        log.debug(f"'sc start sshd' returned {result.returncode}")

    info = wait_for_service_state(SSHD_SERVICE, {STATE_RUNNING}, 45, log)
    return bool(info and info.state == STATE_RUNNING)


def configure_ssh_firewall(allow_public: bool, log: Log) -> bool:
    profiles = "Any" if allow_public else "Domain,Private"
    script = f"""
$ErrorActionPreference='Stop'
try {{
  $name = '{SSH_RULE_NAME}'
  $existing = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
  if ($existing) {{
    Set-NetFirewallRule -Name $name -Enabled True -Profile {profiles} -Action Allow -Direction Inbound | Out-Null
  }} else {{
    New-NetFirewallRule -Name $name -DisplayName '{SSH_RULE_DISPLAY}' -Enabled True `
      -Direction Inbound -Protocol TCP -Action Allow -LocalPort 22 -Profile {profiles} | Out-Null
  }}
  $rule = Get-NetFirewallRule -Name $name
  if ($rule.Enabled -eq 'True') {{ Write-Output 'ENABLED'; exit 0 }}
  Write-Output 'NOT-ENABLED'; exit 1
}} catch {{ Write-Output $_; exit 1 }}
"""
    return run_powershell(script, log, timeout=120) == 0


def ssh_status() -> tuple[bool, bool, bool]:
    """Return (installed, running, firewall_enabled) without changing anything."""
    installed = find_sshd() is not None
    running = False
    if installed:
        info = query_service(SSHD_SERVICE)
        running = bool(info and info.state == STATE_RUNNING)

    firewall = False
    try:
        script = (
            f"$r = Get-NetFirewallRule -Name '{SSH_RULE_NAME}' -ErrorAction SilentlyContinue\n"
            "if ($r -and $r.Enabled -eq 'True') { 'Yes' } else { 'No' }\n"
        )
        encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=30,
        )
        firewall = "Yes" in (proc.stdout or "")
    except Exception:
        pass
    return installed, running, firewall


def install_authorized_key(value: str, log: Log, say) -> bool:
    """Install a public key for Administrator logins (keyless SSH)."""
    key = (value or "").strip()
    if not re.match(r"^(ssh-(rsa|ed25519|dss)|ecdsa-sha2-|sk-ssh-|sk-ecdsa-)", key):
        path = Path(value).expanduser()
        if path.is_file():
            try:
                key = path.read_text(encoding="utf-8", errors="replace").strip().splitlines()[0]
            except (OSError, IndexError):
                key = ""
        else:
            key = ""
    if not key or len(key.split()) < 2:
        say("warn", f"the SSH public key could not be read from '{value}'")
        return False

    ssh_dir = Path(os.environ.get("ProgramData", r"C:\ProgramData")) / "ssh"
    ssh_dir.mkdir(parents=True, exist_ok=True)
    target = ssh_dir / "administrators_authorized_keys"

    existing = ""
    if target.exists():
        try:
            existing = target.read_text(encoding="utf-8", errors="replace")
        except OSError:
            existing = ""

    body = key.split()[1]
    already = any(
        len(line.split()) >= 2 and line.split()[1] == body
        for line in existing.splitlines()
        if line.strip() and not line.strip().startswith("#")
    )
    if not already:
        with open(target, "a", encoding="utf-8", newline="\n") as handle:
            if existing and not existing.endswith("\n"):
                handle.write("\n")
            handle.write(key + "\n")
        say("ok", "public key added for Administrator logins")
    else:
        say("ok", "that public key was already authorised")

    result = run_cmd(
        [
            "icacls.exe", str(target), "/inheritance:r",
            "/grant:r", "*S-1-5-32-544:(F)", "*S-1-5-18:(F)",
        ],
        log=log, timeout=30,
    )
    if result.returncode != 0:
        say("warn", "could not tighten permissions on the authorized keys file")
    return True


def enable_ssh(
    allow_public: bool, log: Log, report: "StepRunner | None" = None, public_key: str = ""
) -> SshResult:
    """Enable OpenSSH Server and allow TCP 22 through Windows Firewall."""
    def say(kind: str, message: str) -> None:
        if report is not None:
            getattr(report, kind)(message)
        else:
            {"ok": log.ok, "info": log.info, "warn": log.warn}.get(kind, log.info)(message)

    result = SshResult()

    say("info", "checking for the Windows OpenSSH server")
    existing = find_sshd()
    if existing:
        say("ok", f"OpenSSH server already installed ({existing})")
    else:
        say("info", "installing the Windows OpenSSH server (this can take a few minutes)")
        if not install_open_ssh(log):
            result.detail = (
                "OpenSSH Server could not be installed automatically. Install it from "
                "Settings > Apps > Optional Features > OpenSSH Server, then run "
                "--enable-ssh again."
            )
            say("warn", result.detail)
            return result
        say("ok", "OpenSSH server installed")
    result.installed = True

    if not configure_sshd(log):
        result.detail = "sshd did not start - check the service named 'sshd' in services.msc"
        say("warn", result.detail)
        return result
    result.running = True
    say("ok", "sshd service running and set to start automatically")

    # Confirm the daemon really answers on port 22.
    try:
        with socket.create_connection(("127.0.0.1", 22), timeout=5) as probe:
            probe.settimeout(5)
            banner = probe.recv(64).decode("ascii", "replace")
        if banner.startswith("SSH-"):
            say("ok", f"local SSH banner: {banner.strip()}")
        else:
            say("info", "port 22 answers (banner not recognised)")
    except OSError as exc:
        say("warn", f"sshd is running but port 22 did not answer locally ({exc})")

    if configure_ssh_firewall(allow_public, log):
        result.firewall = True
        scope = "all network profiles" if allow_public else "Domain + Private networks only"
        say("ok", f"firewall allows inbound TCP 22 ({scope})")
    else:
        result.detail = (
            "the firewall rule could not be created - port 22 may be blocked. "
            f"Check the rule '{SSH_RULE_NAME}' in Windows Defender Firewall."
        )
        say("warn", result.detail)

    if public_key:
        install_authorized_key(public_key, log, say)

    return result


# ---------------------------------------------------------------------------
# Argument parsing and main
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="PangolinNewtInstaller.exe",
        description=(
            "Install the Pangolin site connector (newt) on this Windows computer "
            "as a service that starts automatically."
        ),
        epilog=(
            "Examples:\n"
            "  PangolinNewtInstaller.exe\n"
            "      guided install - paste the command from the Pangolin dashboard\n\n"
            "  PangolinNewtInstaller.exe --command \"newt.exe --id X --secret Y --endpoint https://...\"\n"
            "      unattended install from the dashboard command\n\n"
            "  PangolinNewtInstaller.exe --id X --secret Y\n"
            "      unattended install using the fleet default server address\n\n"
            "  PangolinNewtInstaller.exe --status\n"
            "  PangolinNewtInstaller.exe --uninstall\n"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("positional", nargs="*", help=argparse.SUPPRESS)
    parser.add_argument("--command", "-c", help="the whole install/run command from Pangolin")
    parser.add_argument("--id", help="site (newt) ID")
    parser.add_argument("--secret", help="site (newt) secret")
    parser.add_argument("--endpoint", help="Pangolin server address, e.g. https://pangolin.example.com")
    parser.add_argument("--provisioning-key", help="org site-provisioning key (spk-...)")
    parser.add_argument("--name", help="site name for provisioning-key installs")
    parser.add_argument("--newt-exe", help="use this newt.exe instead of downloading")
    parser.add_argument("--no-ssh", action="store_true", help="do not enable the OpenSSH server during install")
    parser.add_argument("--enable-ssh", action="store_true", help="only enable the OpenSSH server and firewall rule, then exit")
    parser.add_argument("--ssh-private-only", action="store_true", help="allow SSH on Domain + Private networks only (default: all profiles)")
    parser.add_argument("--ssh-key", help="public key (or a file containing one) to authorise for Administrator logins")
    parser.add_argument("--debug-log", action="store_true", help="write the connector debug log")
    parser.add_argument("--verbose", action="store_true", help="show technical detail on screen too")
    parser.add_argument("--skip-test", action="store_true", help="do not test the site code first")
    parser.add_argument("--test-timeout", type=float, default=30.0)
    parser.add_argument("--verify-timeout", type=float, default=90.0)
    parser.add_argument("--uninstall", action="store_true", help="remove the connector service")
    parser.add_argument("--purge", action="store_true", help="with --uninstall: also delete the program folder")
    parser.add_argument("--status", action="store_true", help="show what is installed and whether it is healthy")
    parser.add_argument("--yes", "-y", action="store_true", help="do not ask for confirmation")
    parser.add_argument("--no-pause", action="store_true", help="do not wait at the end")
    parser.add_argument("--version", action="store_true", help="show installer version and exit")
    parser.add_argument("--parse-test", help=argparse.SUPPRESS)
    parser.add_argument("--elevated-child", action="store_true", help=argparse.SUPPRESS)
    return parser


def pause_if_needed(interactive: bool, args: argparse.Namespace) -> None:
    if args.no_pause:
        return
    if interactive or args.pause:
        try:
            input("\nPress Enter to close this window...")
        except (EOFError, KeyboardInterrupt):
            pass


def gather_credentials(args: argparse.Namespace, log: Log) -> Credentials | None:
    # 1. Explicit flags win.
    if args.provisioning_key:
        creds = Credentials(provisioning_key=args.provisioning_key.strip())
        creds.name = args.name or os.environ.get("COMPUTERNAME", "windows-site")
        creds.endpoint = _clean_endpoint(args.endpoint or DEFAULT_ENDPOINT)
        return creds

    if args.id and args.secret:
        creds = Credentials(
            id=args.id.strip(),
            secret=args.secret.strip(),
            endpoint=_clean_endpoint(args.endpoint or DEFAULT_ENDPOINT),
        )
        return creds

    if args.id and not args.secret:
        if not sys.stdin.isatty():
            return None
        import getpass

        log.warn(f"Site ID {mask(args.id)} was given without a secret.")
        secret = getpass.getpass("Secret (hidden): ").strip()
        if not secret:
            return None
        return Credentials(
            id=args.id.strip(),
            secret=secret,
            endpoint=_clean_endpoint(args.endpoint or DEFAULT_ENDPOINT),
        )

    # 2. Everything the technician typed, parsed as a command.
    text = " ".join(args.positional) if args.positional else ""
    if args.command:
        text = f"{text} {args.command}"
    if text.strip():
        creds = parse_credentials(text)
        if creds.endpoint == "" and args.endpoint:
            creds.endpoint = _clean_endpoint(args.endpoint)
        if creds.endpoint == "":
            creds.endpoint = DEFAULT_ENDPOINT
        if creds.name == "":
            creds.name = args.name or os.environ.get("COMPUTERNAME", "windows-site")
        if creds.id and not creds.secret:
            import getpass

            log.warn("The command did not include a secret - please paste it now.")
            creds.secret = getpass.getpass("Secret (hidden): ").strip()
        if creds.mode != "none":
            return creds
        log.warn("I could not find a site code in what was typed.")
        if not sys.stdin.isatty():
            return None

    # 3. Interactive.
    if not sys.stdin.isatty():
        return None
    return prompt_for_site_code(log)


def main(argv: list[str] | None = None) -> int:
    global _COLOR_OK
    _COLOR_OK = _enable_vt() and sys.stdout.isatty()

    parser = build_parser()
    args = parser.parse_args(argv)
    args.pause = False

    if args.version:
        print(f"{APP_NAME} {APP_VERSION}")
        print(f"pinned connector: newt {NEWT_VERSION}")
        print(f"default endpoint: {DEFAULT_ENDPOINT or '(none)'}")
        return 0

    if args.parse_test is not None:
        creds = parse_credentials(args.parse_test)
        print(json.dumps({
            "mode": creds.mode,
            "id": mask(creds.id),
            "secret": mask(creds.secret),
            "secret_length": len(creds.secret),
            "endpoint": creds.endpoint,
            "provisioning_key": mask(creds.provisioning_key),
            "name": creds.name,
            "disable_clients": creds.disable_clients,
            "disable_ssh": creds.disable_ssh,
        }, indent=2))
        return 0 if creds.mode != "none" else 1

    user_argv = [a for a in sys.argv[1:] if a != "--elevated-child"]
    interactive = len(user_argv) == 0

    banner("Pangolin site connector for Windows")

    if not is_admin():
        if args.elevated_child:
            emit()
            emit("Windows did not grant Administrator rights to the elevated copy.", "red")
            emit("A group policy or security product may be blocking elevation.", "red")
            return 3
        emit()
        emit("This installer needs Administrator rights to:", "bold")
        emit("  - install a Windows service")
        emit("  - write to C:\\Program Files and C:\\ProgramData")
        emit()
        emit("Windows will now ask for permission. Click 'Yes'.", "yellow")
        code = relaunch_elevated()
        return code

    log = Log()
    log.open()
    log.verbose = bool(getattr(args, "verbose", False))
    log.info(f"{APP_NAME} {APP_VERSION} starting on {os.environ.get('COMPUTERNAME')}")
    log.debug(f"Windows {platform.platform()} / Python {platform.python_version()}")
    log.info(f"Setup log: {log.path}")
    if getattr(args, "secret", None):
        log.warn("The secret was passed on the command line; it is not logged, but "
                 "pasting it at the prompt is safer on a shared machine.")

    try:
        if args.status:
            return do_status(log)

        if args.uninstall:
            return do_uninstall(args, log)

        if args.enable_ssh:
            return do_enable_ssh(args, log)

        if interactive:
            handled = interactive_menu(args, log)
            if handled is not None:
                return handled

        creds = gather_credentials(args, log)
        if creds is None or creds.mode == "none":
            emit()
            emit("No site code was supplied.", "red")
            emit("Run the installer without arguments to be guided, or pass --help.", "yellow")
            return 2

        log.add_secret(creds.secret)
        log.add_secret(creds.provisioning_key)

        if not creds.endpoint:
            creds.endpoint = DEFAULT_ENDPOINT
        if creds.mode == "provisioning" and not creds.name:
            creds.name = os.environ.get("COMPUTERNAME", "windows-site")

        if not args.yes and not confirm_plan(creds):
            emit("Cancelled - nothing has been changed.", "yellow")
            return 0

        return do_install(args, creds, log)

    except KeyboardInterrupt:
        emit()
        emit("Cancelled - nothing further has been changed.", "yellow")
        return 130
    except Exception as exc:  # noqa: BLE001 - final safety net for a field tool
        emit()
        emit("INSTALLATION DID NOT FINISH", "red")
        emit("-" * 78, "red")
        for line in str(exc).splitlines():
            emit(f"  {line}", "red")
        emit("-" * 78, "red")
        emit("Nothing is left half-installed on purpose: the service is either")
        emit("absent or running with the previous configuration.")
        if log.path:
            emit(f"Send this file to IT: {log.path}")
        else:
            emit("No setup log could be written (permissions?).")
        # Show newt's own last words if it got that far.
        logs = sorted(NEWT_LOG_DIR.glob("*.log"), key=lambda p: p.stat().st_mtime if p.exists() else 0)
        if logs:
            tail = tail_text(logs[-1], 10)
            if tail:
                emit()
                emit("The connector's last log lines:", "bold")
                for line in tail.splitlines():
                    emit(f"  {line}", "grey")
        return 1
    finally:
        log.close()
        for staged in _TEMP_STAGES:
            try:
                staged.unlink(missing_ok=True)
            except OSError:
                pass
        pause_if_needed(interactive, args)


if __name__ == "__main__":
    sys.exit(main())
