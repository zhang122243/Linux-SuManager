# SPDX-License-Identifier: GPL-3.0-or-later
"""Shared helpers for Linux SuManager (PAM helper, UI and installer/tests)."""

from __future__ import annotations

import configparser
import fcntl
import hashlib
import json
import os
import pwd
import shlex
import stat
import tempfile
import time
from contextlib import contextmanager
from dataclasses import dataclass

APP_NAME = "Linux SuManager"
INSTALL_DIR = "/usr/local/lib/sumanager"
PAM_HELPER = INSTALL_DIR + "/sumanager-pam"
UI_HELPER = INSTALL_DIR + "/sumanager-ui"
CONFIG_PATH = "/etc/sumanager/sumanager.conf"
RUNTIME_DIR = "/run/sumanager"
MAX_REMEMBER_SECONDS = 900
DEFAULT_TIMEOUT = 30
DEFAULT_REMEMBER_SECONDS = 300
DEFAULT_SERVICES = ("su", "su-l", "sudo", "sudo-i")

# Shells and launchers that are usually only an intermediary between the real
# application and su/sudo.  The requester shown in the dialog and used for the
# "remember" grant is the nearest ancestor that is not in this set.
SHELL_WRAPPERS = frozenset(
    {
        "sh",
        "bash",
        "dash",
        "zsh",
        "fish",
        "ksh",
        "mksh",
        "csh",
        "tcsh",
        "busybox",
        "env",
        "su",
        "su-l",
        "sudo",
        "sudo-i",
        "pkexec",
        "runuser",
        "setsid",
        "nohup",
        "xargs",
    }
)


def default_config_text() -> str:
    return (
        "# Linux SuManager configuration\n"
        "# Changes take effect on the next privilege request.\n"
        "[general]\n"
        "# Seconds before the dialog automatically denies the request (0 = no timeout).\n"
        "timeout = 30\n"
        "# How long \"remember this choice\" lasts for the same app + exact command\n"
        "# (0 disables the checkbox, maximum 900 seconds). Grants are cleared on reboot.\n"
        "remember_seconds = 300\n"
        "# PAM services that trigger the Linux SuManager dialog.\n"
        "enabled_services = su, su-l, sudo, sudo-i\n"
    )


@dataclass(frozen=True)
class Config:
    timeout: int = DEFAULT_TIMEOUT
    remember_seconds: int = DEFAULT_REMEMBER_SECONDS
    enabled_services: tuple[str, ...] = DEFAULT_SERVICES


def _clamp_int(value, default: int, low: int, high: int) -> int:
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def load_config(path: str | None = None) -> Config:
    """Load /etc/sumanager/sumanager.conf, falling back to safe defaults."""
    if path is None:
        # Unprivileged mode is only used by tests / local development.  Never
        # honour environment overrides when running with effective root.
        if os.geteuid() != 0 and os.environ.get("SUMANAGER_CONFIG"):
            path = os.environ["SUMANAGER_CONFIG"]
        else:
            path = CONFIG_PATH

    timeout = DEFAULT_TIMEOUT
    remember = DEFAULT_REMEMBER_SECONDS
    services: tuple[str, ...] = DEFAULT_SERVICES
    parser = configparser.ConfigParser(interpolation=None)
    try:
        if os.path.isfile(path) and os.path.getsize(path) < 64 * 1024:
            parser.read(path, encoding="utf-8")
            if parser.has_section("general"):
                section = parser["general"]
                timeout = _clamp_int(section.get("timeout", timeout), DEFAULT_TIMEOUT, 0, 600)
                remember = _clamp_int(
                    section.get("remember_seconds", remember),
                    DEFAULT_REMEMBER_SECONDS,
                    0,
                    MAX_REMEMBER_SECONDS,
                )
                if "enabled_services" in section:
                    parsed = tuple(
                        item.strip().lower()
                        for item in section.get("enabled_services", "").split(",")
                        if item.strip()
                    )
                    services = parsed
    except (OSError, configparser.Error, ValueError):
        pass
    return Config(timeout=timeout, remember_seconds=remember, enabled_services=services)


def ensure_secure_dir(path: str, owner_uid: int, mode: int = 0o700) -> str:
    """Create a directory if needed and make sure it is owned and private."""
    try:
        os.mkdir(path, mode)
    except FileExistsError:
        pass
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
        raise RuntimeError(f"unsafe runtime directory: {path}")
    if st.st_uid != owner_uid:
        raise RuntimeError(f"runtime directory has wrong owner: {path}")
    if stat.S_IMODE(st.st_mode) != mode:
        os.chmod(path, mode)
    return path


def runtime_dir() -> str:
    """Return the private directory for grants and per-request state.

    With effective root (production PAM helper) it is /run/sumanager, owned by
    root, so unprivileged processes cannot forge grants or decisions.  The
    unprivileged branch exists only for local development and tests.
    """
    if os.geteuid() == 0:
        return ensure_secure_dir(RUNTIME_DIR, 0)
    base = os.environ.get("SUMANAGER_STATE_DIR") or os.path.join(
        os.environ.get("XDG_RUNTIME_DIR") or "/tmp", f"sumanager-{os.getuid()}"
    )
    return ensure_secure_dir(base, os.getuid())


def read_proc_stat(pid: int, proc_root: str = "/proc") -> dict:
    path = os.path.join(proc_root, str(pid), "stat")
    with open(path, "rb") as handle:
        data = handle.read()
    left = data.find(b"(")
    right = data.rfind(b")")
    if left < 0 or right < 0 or right <= left:
        raise ValueError("malformed /proc stat")
    comm = data[left + 1 : right].decode("utf-8", "replace")
    rest = data[right + 2 :].split()
    # rest[0] = state (field 3), rest[1] = ppid (field 4),
    # rest[19] = starttime (field 22).
    if len(rest) < 20:
        raise ValueError("short /proc stat")
    return {
        "pid": int(pid),
        "comm": comm,
        "ppid": int(rest[1]),
        "starttime": int(rest[19]),
    }


def _read_small_file(path: str) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as handle:
            return handle.read().strip()
    except OSError:
        return ""


def read_proc_info(pid: int, proc_root: str = "/proc") -> dict:
    base = os.path.join(proc_root, str(pid))
    info = read_proc_stat(pid, proc_root)
    try:
        with open(os.path.join(base, "cmdline"), "rb") as handle:
            raw = handle.read()
        argv = [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]
    except OSError:
        argv = []
    if not argv:
        argv = [info["comm"]]
    try:
        exe = os.readlink(os.path.join(base, "exe"))
    except OSError:
        exe = ""
    info.update(
        {
            "argv": argv,
            "exe": exe,
            "sessionid": _read_small_file(os.path.join(base, "sessionid")),
            "loginuid": _read_small_file(os.path.join(base, "loginuid")),
        }
    )
    return info


def read_proc_environ(pid: int, proc_root: str = "/proc") -> dict[str, str]:
    """Best-effort read of a process environment (used for display discovery)."""
    result: dict[str, str] = {}
    try:
        with open(os.path.join(proc_root, str(pid), "environ"), "rb") as handle:
            raw = handle.read()
    except OSError:
        return result
    for item in raw.split(b"\0"):
        if b"=" in item:
            key, value = item.split(b"=", 1)
            result[key.decode("utf-8", "replace")] = value.decode("utf-8", "replace")
    return result


def collect_ancestors(start_pid: int, proc_root: str = "/proc", max_depth: int = 6) -> list[dict]:
    ancestors: list[dict] = []
    seen: set[int] = set()
    pid = int(start_pid)
    while pid > 1 and pid not in seen and len(ancestors) < max_depth:
        try:
            info = read_proc_info(pid, proc_root)
        except (OSError, ValueError, IndexError):
            break
        ancestors.append(info)
        seen.add(pid)
        pid = info["ppid"]
    return ancestors


def _is_wrapper(info: dict) -> bool:
    names = {info.get("comm", "").lower()}
    exe = info.get("exe", "")
    if exe:
        names.add(os.path.basename(exe).lower())
    return bool(names & SHELL_WRAPPERS)


@dataclass
class Request:
    service: str
    service_group: str
    pam_user: str
    invoking_user: str
    invoking_uid: int
    target_user: str
    elevator: dict
    requester: dict
    ancestors: list[dict]
    command: str
    audit_session: str
    loginuid: str

    def grant_key(self) -> str:
        """Hash identifying app + exact elevated command + login session."""
        requester = self.requester
        requester_key = (requester.get("exe") or requester.get("comm", "")) + "\x00" + "\x00".join(
            requester.get("argv") or []
        )
        argv = self.elevator.get("argv") or [self.elevator.get("comm", "")]
        parts = [
            str(self.invoking_uid),
            self.audit_session,
            self.loginuid,
            self.service_group,
            self.target_user,
            requester_key,
            "\x00".join(argv),
        ]
        return hashlib.sha256("\x1f".join(parts).encode("utf-8", "replace")).hexdigest()

    def to_ui(self, timeout: int, remember_seconds: int) -> dict:
        chain = [{"name": item["comm"], "pid": item["pid"]} for item in reversed(self.ancestors[:4])]
        chain.append({"name": self.elevator["comm"], "pid": self.elevator["pid"]})
        elevator_argv = [str(arg) for arg in self.elevator.get("argv") or []]
        requester_argv = [str(arg) for arg in self.requester.get("argv") or []]
        return {
            "service": self.service,
            "service_group": self.service_group,
            "invoking_user": self.invoking_user,
            "target_user": self.target_user,
            "app": {
                "name": self.requester.get("comm", "?"),
                "exe": self.requester.get("exe", ""),
                "pid": self.requester.get("pid", 0),
                "argv": requester_argv[:16],
            },
            "elevator": {
                "name": self.elevator.get("comm", "?"),
                "pid": self.elevator.get("pid", 0),
                "argv": elevator_argv[:32],
            },
            "command": _short(self.command, 400),
            "chain": chain,
            "timeout": timeout,
            "remember_seconds": remember_seconds,
        }


def _short(text: str, limit: int) -> str:
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def analyze_request(
    service: str,
    pam_user: str,
    invoking_uid: int,
    invoking_user: str,
    caller_pid: int,
    proc_root: str = "/proc",
) -> tuple[Request | None, str]:
    """Resolve who is asking for root and build a Request.

    Returns (request, "ok") on success or (None, reason) when the request
    should not be intercepted and normal password authentication should run.
    """
    normalized = (service or "").strip().lower()
    if normalized in ("su", "su-l"):
        group = "su"
        target = (pam_user or "root").strip() or "root"
    elif normalized in ("sudo", "sudo-i"):
        group = "sudo"
        target = "root"
    else:
        return None, "unsupported-service"

    if invoking_uid == 0:
        return None, "root-caller"

    if group == "su":
        # su sets PAM_USER to the target account.  Only protect elevation to
        # uid 0; switching between normal users keeps using the password.
        try:
            target_uid = pwd.getpwnam(target).pw_uid
        except KeyError:
            return None, "unknown-target"
        if target_uid != 0:
            return None, "non-root-target"

    try:
        elevator = read_proc_info(caller_pid, proc_root)
    except (OSError, ValueError, IndexError):
        return None, "caller-unreadable"

    ancestors = collect_ancestors(elevator["ppid"], proc_root)
    if ancestors:
        requester = next((item for item in ancestors if not _is_wrapper(item)), ancestors[0])
    else:
        requester = dict(elevator)

    command_argv = elevator.get("argv") or [elevator.get("comm", normalized)]
    command = shlex.join(command_argv)
    audit_session = elevator.get("sessionid", "") or ""
    loginuid = elevator.get("loginuid", "") or ""
    if loginuid in ("4294967295", "-1"):
        loginuid = ""

    return (
        Request(
            service=normalized,
            service_group=group,
            pam_user=target if group == "su" else (pam_user or invoking_user),
            invoking_user=invoking_user,
            invoking_uid=int(invoking_uid),
            target_user=target,
            elevator=elevator,
            requester=requester,
            ancestors=ancestors,
            command=command,
            audit_session=audit_session,
            loginuid=loginuid,
        ),
        "ok",
    )


class GrantStore:
    """Short-lived allow/deny grants stored in the private runtime directory."""

    def __init__(self, directory: str | None = None):
        self.dir = directory or runtime_dir()
        self.path = os.path.join(self.dir, "grants.json")
        self.lock_path = os.path.join(self.dir, "grants.lock")

    @contextmanager
    def _locked(self):
        fd = os.open(self.lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            os.fchmod(fd, 0o600)
            fcntl.flock(fd, fcntl.LOCK_EX)
            yield
        finally:
            try:
                fcntl.flock(fd, fcntl.LOCK_UN)
            finally:
                os.close(fd)

    def _load(self) -> dict:
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError):
            return {}
        grants = data.get("grants") if isinstance(data, dict) else None
        return grants if isinstance(grants, dict) else {}

    @staticmethod
    def _prune(grants: dict, now: float) -> dict:
        active = {}
        for key, entry in grants.items():
            if not isinstance(entry, dict):
                continue
            expires = entry.get("expires")
            if (
                entry.get("action") in ("allow", "deny")
                and isinstance(expires, (int, float))
                and expires > now
            ):
                active[key] = entry
        return active

    def _save(self, grants: dict) -> None:
        fd, tmp_path = tempfile.mkstemp(prefix=".grants.", dir=self.dir)
        try:
            os.fchmod(fd, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump({"version": 1, "grants": grants}, handle, ensure_ascii=False, indent=2)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, self.path)
        except BaseException:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
            raise

    def lookup(self, key: str, now: float | None = None) -> str | None:
        now = time.time() if now is None else now
        with self._locked():
            entry = self._prune(self._load(), now).get(key)
        return entry["action"] if entry else None

    def store(self, key: str, action: str, expires_at: float, label: str = "") -> None:
        if action not in ("allow", "deny"):
            raise ValueError("invalid grant action")
        now = time.time()
        with self._locked():
            grants = self._prune(self._load(), now)
            grants[key] = {
                "action": action,
                "expires": float(expires_at),
                "created": now,
                "label": _short(label, 200),
            }
            self._save(grants)

    def list_active(self, now: float | None = None) -> dict:
        now = time.time() if now is None else now
        with self._locked():
            return self._prune(self._load(), now)

    def clear(self) -> None:
        with self._locked():
            self._save({})
