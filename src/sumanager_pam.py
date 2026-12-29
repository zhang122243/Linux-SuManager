#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-3.0-or-later
"""Linux SuManager PAM helper.

Installed as /usr/local/lib/sumanager/sumanager-pam and called from the PAM auth
stack via pam_exec.so:

    auth [success=done default=ignore] pam_exec.so quiet .../sumanager-pam gate-prompt
    auth [success=die  default=ignore] pam_exec.so quiet .../sumanager-pam gate-denied

pam_exec.so is deliberately used WITHOUT its "seteuid" option: that option
would call setuid(geteuid()) in the helper, making its real UID 0 too.  By
default the helper keeps the caller's real UID (the requesting user) and the
effective UID 0 (because su/sudo are setuid root), so it can read /run/sumanager
and still knows who is asking.  It never shows a GUI as root: the PyQt dialog
is spawned as the requesting user after dropping privileges.  Decisions are
passed back through a private pipe (the dialog's stdout) and recorded in
/run/sumanager.
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import os
import pwd
import re
import signal
import stat
import subprocess
import syslog
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sumanager_common as common  # noqa: E402

LOG_TAG = "sumanager"
LOCALE_KEYS = (
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LC_CTYPE",
    "LC_MESSAGES",
    "LC_NUMERIC",
    "LC_TIME",
    "LC_MONETARY",
    "LC_PAPER",
    "LC_NAME",
    "LC_ADDRESS",
    "LC_TELEPHONE",
    "LC_MEASUREMENT",
    "LC_IDENTIFICATION",
)
DISPLAY_RE = re.compile(r"^:[0-9]+(\.[0-9]+)?$")


def log(message: str, priority: int = syslog.LOG_NOTICE) -> None:
    try:
        syslog.openlog(LOG_TAG, syslog.LOG_PID, syslog.LOG_AUTHPRIV)
        syslog.syslog(priority, message)
    except Exception:
        pass


def _username(uid: int) -> str:
    try:
        return pwd.getpwuid(uid).pw_name
    except KeyError:
        return str(uid)


def ui_script_path() -> str:
    for candidate in ("sumanager-ui", "sumanager_ui.py"):
        path = os.path.join(HERE, candidate)
        if os.path.isfile(path):
            return path
    raise RuntimeError("Linux SuManager UI helper not found")


# ---------------------------------------------------------------------------
# Per-request state shared between the two pam_exec invocations
# ---------------------------------------------------------------------------


def _state_dir() -> str:
    directory = os.path.join(common.runtime_dir(), "state")
    owner = 0 if os.geteuid() == 0 else os.getuid()
    return common.ensure_secure_dir(directory, owner)


def _state_file() -> str:
    caller = os.getppid()
    try:
        starttime = common.read_proc_stat(caller)["starttime"]
    except (OSError, ValueError, IndexError):
        starttime = 0
    return os.path.join(_state_dir(), f"state-{caller}-{starttime}.json")


def _write_state(state: str) -> None:
    path = _state_file()
    fd, tmp_path = tempfile.mkstemp(prefix=".state.", dir=os.path.dirname(path))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump({"state": state, "time": time.time()}, handle)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def _read_state() -> str | None:
    path = _state_file()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return None
    state = data.get("state") if isinstance(data, dict) else None
    return state if state in ("allow", "deny", "deny-latched") else None


def _gate_denied_state() -> int:
    """Return 0 (deny) when the pending state for this caller is a denial.

    A denial is latched for the lifetime of the calling su/sudo process so
    authentication retries (sudo tries up to three times) fail immediately
    instead of showing the dialog again.
    """
    path = _state_file()
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except FileNotFoundError:
        return 1
    except (OSError, ValueError):
        return 1
    state = data.get("state") if isinstance(data, dict) else None
    if state == "deny":
        try:
            _write_state("deny-latched")
        except OSError:
            pass
        return 0
    if state == "deny-latched":
        return 0
    if state == "allow":
        try:
            os.unlink(path)
        except OSError:
            pass
    return 1


def _prune_old_states() -> None:
    """Remove stale state files left behind after allowed requests."""
    directory = _state_dir()
    cutoff = time.time() - 3600
    try:
        names = os.listdir(directory)
    except OSError:
        return
    for name in names:
        if not (name.startswith("state-") and name.endswith(".json")):
            continue
        path = os.path.join(directory, name)
        try:
            if os.stat(path).st_mtime < cutoff:
                os.unlink(path)
        except OSError:
            pass


# ---------------------------------------------------------------------------
# Trusted desktop environment discovery (root mode)
# ---------------------------------------------------------------------------


def _run_loginctl(args: list[str]) -> str:
    try:
        result = subprocess.run(
            ["loginctl", *args],
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=5,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return ""
    return result.stdout if result.returncode == 0 else ""


def _parse_kv(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for line in text.splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            parsed[key.strip()] = value.strip()
    return parsed


def _user_session_ids(uid: int) -> list[str]:
    props = _parse_kv(_run_loginctl(["show-user", str(uid), "-p", "Sessions"]))
    ids = props.get("Sessions", "").split()
    if not ids:
        for line in _run_loginctl(["list-sessions", "--no-legend"]).splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[1] == str(uid):
                ids.append(parts[0])
    return ids


def _pick_session(uid: int) -> dict[str, str] | None:
    candidates: list[tuple[tuple, dict[str, str]]] = []
    for session_id in _user_session_ids(uid):
        props = _parse_kv(_run_loginctl(["show-session", session_id]))
        if not props:
            continue
        if props.get("User") != str(uid) or props.get("Class") != "user":
            continue
        if props.get("Remote", "no") != "no":
            continue
        session_type = props.get("Type", "")
        if session_type not in ("x11", "wayland"):
            continue
        if props.get("State") != "active":
            continue
        score = (
            1 if props.get("Active") == "yes" else 0,
            1 if session_type == "x11" else 0,
            1 if props.get("Display") else 0,
        )
        candidates.append((score, props))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def _scan_session_env(uid: int, session_id: str) -> dict[str, str]:
    """Fallback lookup for XAUTHORITY/locale when the leader env is unreadable.

    Only values that cannot redirect the dialog to another display are taken
    from this untrusted source (DISPLAY itself always comes from logind).
    """
    try:
        entries = os.listdir("/proc")
    except OSError:
        return {}
    for entry in entries:
        if not entry.isdigit():
            continue
        pid = int(entry)
        if pid == os.getpid():
            continue
        try:
            if os.stat(f"/proc/{pid}").st_uid != uid:
                continue
        except OSError:
            continue
        env = common.read_proc_environ(pid)
        if env.get("XDG_SESSION_ID") == session_id and (
            env.get("XAUTHORITY") or env.get("WAYLAND_DISPLAY") or env.get("DISPLAY")
        ):
            return env
    return {}


def _safe_owned_file(path: str, uid: int) -> bool:
    if not path or "\x00" in path or not os.path.isabs(path):
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode) and st.st_uid == uid and not (stat.S_IMODE(st.st_mode) & 0o022)


def _safe_owned_dir(path: str, uid: int) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and st.st_uid == uid and not (stat.S_IMODE(st.st_mode) & 0o022)


def _is_socket(path: str, uid: int) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISSOCK(st.st_mode) and st.st_uid == uid


def _default_locale() -> dict[str, str]:
    locale: dict[str, str] = {}
    try:
        with open("/etc/default/locale", "r", encoding="utf-8") as handle:
            for line in handle:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                key, value = line.split("=", 1)
                key = key.strip()
                if key in LOCALE_KEYS:
                    locale[key] = value.strip().strip('"').strip("'")
    except OSError:
        pass
    return locale


def _find_xauthority(uid: int, home: str, session_env: dict[str, str]) -> str | None:
    candidates = [
        f"/run/user/{uid}/.Xauthority",
        session_env.get("XAUTHORITY", ""),
        os.path.join(home, ".Xauthority") if home else "",
    ]
    for candidate in candidates:
        if _safe_owned_file(candidate, uid):
            return candidate
    return None


def _base_user_env(uid: int) -> dict[str, str] | None:
    try:
        pw = pwd.getpwuid(uid)
    except KeyError:
        return None
    env = {
        "HOME": pw.pw_dir,
        "USER": pw.pw_name,
        "LOGNAME": pw.pw_name,
        "SHELL": pw.pw_shell or "/bin/sh",
        "PATH": "/usr/local/bin:/usr/bin:/bin",
    }
    runtime = f"/run/user/{uid}"
    if _safe_owned_dir(runtime, uid):
        env["XDG_RUNTIME_DIR"] = runtime
        bus = os.path.join(runtime, "bus")
        if _is_socket(bus, uid):
            env["DBUS_SESSION_BUS_ADDRESS"] = f"unix:path={bus}"
    return env


def discover_ui_env(uid: int) -> dict[str, str] | None:
    """Return a minimal sanitized environment for the GUI process.

    In production (euid 0) the display is resolved from systemd-logind and
    the session leader's environment, never from the requesting process, so a
    malicious caller cannot point the dialog at its own fake X server.
    """
    if os.geteuid() != 0:
        # Local development / tests only.
        env: dict[str, str] = {}
        for key in (
            "DISPLAY",
            "WAYLAND_DISPLAY",
            "XAUTHORITY",
            "XDG_RUNTIME_DIR",
            "DBUS_SESSION_BUS_ADDRESS",
            "LANG",
            "LANGUAGE",
            "LC_ALL",
            "LC_CTYPE",
            "LC_MESSAGES",
            "QT_QPA_PLATFORM",
        ):
            value = os.environ.get(key)
            if value:
                env[key] = value
        if not (env.get("DISPLAY") or env.get("WAYLAND_DISPLAY")):
            return None
        try:
            pw = pwd.getpwuid(uid)
        except KeyError:
            return None
        env.setdefault("HOME", pw.pw_dir)
        env.setdefault("USER", pw.pw_name)
        env.setdefault("LOGNAME", pw.pw_name)
        env.setdefault("PATH", "/usr/local/bin:/usr/bin:/bin")
        env.setdefault("LANG", "C.UTF-8")
        return env

    props = _pick_session(uid)
    if not props:
        return None
    session_id = props.get("Id", "")
    leader = props.get("Leader", "")
    leader_env: dict[str, str] = {}
    if leader.isdigit():
        leader_env = common.read_proc_environ(int(leader))
    # XAUTHORITY/locale may come from another process of the same login
    # session if the leader's environment is unreadable; DISPLAY and
    # WAYLAND_DISPLAY must never come from that untrusted fallback.
    session_env = leader_env or _scan_session_env(uid, session_id)

    env = _base_user_env(uid)
    if env is None:
        return None
    try:
        home = env["HOME"]
    except KeyError:
        home = ""

    # Locale: system default, optionally overridden by the session's locale.
    locale = _default_locale()
    for key in LOCALE_KEYS:
        value = session_env.get(key)
        if value and len(value) < 64 and "\x00" not in value:
            locale[key] = value
    if not locale.get("LANG") and not locale.get("LC_ALL"):
        locale["LANG"] = "C.UTF-8"
    env.update(locale)

    session_type = props.get("Type", "")
    if session_type == "x11":
        # Logind's Display value is the trusted source; the session leader is
        # the only other acceptable fallback.
        display = props.get("Display", "") or leader_env.get("DISPLAY", "")
        if not DISPLAY_RE.match(display):
            return None
        xauthority = _find_xauthority(uid, home, session_env)
        env["DISPLAY"] = display
        env["QT_QPA_PLATFORM"] = "xcb"
        if xauthority:
            env["XAUTHORITY"] = xauthority
        return env

    if session_type == "wayland":
        runtime = env.get("XDG_RUNTIME_DIR", "")
        wayland_display = leader_env.get("WAYLAND_DISPLAY", "")
        # Only trust the leader environment for Wayland sockets: a fake
        # compositor would otherwise be able to auto-accept its own dialog.
        if (
            not runtime
            or not wayland_display
            or wayland_display in (".", "..")
            or "/" in wayland_display
        ):
            return None
        if not _is_socket(os.path.join(runtime, wayland_display), uid):
            return None
        env["WAYLAND_DISPLAY"] = wayland_display
        env["QT_QPA_PLATFORM"] = "wayland"
        return env
    return None


def _run_ui(env: dict[str, str], payload: dict, uid: int, timeout: int) -> tuple[dict | None, str | None]:
    ui = ui_script_path()
    cmd = [sys.executable, "-I", "-B", ui]
    kwargs: dict = {
        "stdin": subprocess.PIPE,
        "stdout": subprocess.PIPE,
        "stderr": subprocess.PIPE,
        "env": env,
        "cwd": "/",
        "start_new_session": True,
        "umask": 0o077,
    }
    if os.geteuid() == 0:
        try:
            pw = pwd.getpwuid(uid)
        except KeyError:
            return None, "no-passwd-entry"
        kwargs.update(user=uid, group=pw.pw_gid, extra_groups=[])
    wait_for = (timeout + 15) if timeout > 0 else 300
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    try:
        proc = subprocess.Popen(cmd, **kwargs)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        return None, f"spawn-failed:{exc}"
    try:
        out, err = proc.communicate(input=data, timeout=wait_for)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            proc.communicate(timeout=2)
        except Exception:
            pass
        return None, "ui-hung"
    if proc.returncode != 0:
        detail = err.decode("utf-8", "replace").strip().splitlines()[-1:] or [""]
        return None, f"ui-exit-{proc.returncode}:{detail[0][:160]}"
    text = out.decode("utf-8", "replace").strip()
    if not text:
        return None, "ui-no-output"
    try:
        result = json.loads(text.splitlines()[-1])
    except ValueError:
        return None, "ui-bad-output"
    if not isinstance(result, dict):
        return None, "ui-bad-result"
    return result, None


# ---------------------------------------------------------------------------
# PAM entry points
# ---------------------------------------------------------------------------


def gate_prompt() -> int:
    cfg = common.load_config()
    service = os.environ.get("PAM_SERVICE", "").strip()
    pam_user = os.environ.get("PAM_USER", "").strip()
    pam_type = os.environ.get("PAM_TYPE", "").strip()
    if pam_type and pam_type != "auth":
        return 1
    if service.lower() not in cfg.enabled_services:
        return 1

    invoking_uid = os.getuid()
    if invoking_uid == 0:
        return 1
    # A previous Deny/timeout in this same su/sudo process must stay denied
    # (no repeated dialogs on PAM retries).
    if _read_state() in ("deny", "deny-latched"):
        return 1
    caller_pid = os.getppid()
    request, reason = common.analyze_request(
        service, pam_user, invoking_uid, _username(invoking_uid), caller_pid
    )
    if request is None:
        return 1

    _prune_old_states()
    store = common.GrantStore()
    key = request.grant_key()
    now = time.time()
    label = f"{request.service_group}: {request.command[:180]} (via {request.requester.get('comm', '?')})"
    app_name = request.requester.get("comm", "?")

    granted = store.lookup(key, now)
    if granted == "allow":
        _write_state("allow")
        log(
            f"ALLOW (remembered grant) user={request.invoking_user} service={request.service} "
            f"target={request.target_user} app={app_name} cmd={request.command[:300]!r}"
        )
        return 0
    if granted == "deny":
        _write_state("deny")
        log(
            f"DENY (remembered grant) user={request.invoking_user} service={request.service} "
            f"target={request.target_user} app={app_name} cmd={request.command[:300]!r}"
        )
        return 1

    env = discover_ui_env(invoking_uid)
    if env is None:
        log(
            f"no reachable desktop session, falling back to password: user={request.invoking_user} "
            f"service={request.service} app={app_name}"
        )
        return 1

    payload = request.to_ui(cfg.timeout, cfg.remember_seconds)
    result, error = _run_ui(env, payload, invoking_uid, cfg.timeout)
    if result is None:
        log(
            f"UI unavailable ({error}), falling back to password: user={request.invoking_user} "
            f"service={request.service} app={app_name}",
            syslog.LOG_WARNING,
        )
        return 1

    decision = str(result.get("decision", "")).strip().lower()
    remember = bool(result.get("remember", False)) and cfg.remember_seconds > 0

    if decision == "allow":
        if remember:
            store.store(key, "allow", time.time() + cfg.remember_seconds, label)
        _write_state("allow")
        log(
            f"ALLOW user={request.invoking_user} service={request.service} target={request.target_user} "
            f"app={app_name} remember={remember} cmd={request.command[:300]!r}"
        )
        return 0

    if decision in ("deny", "timeout", "cancel"):
        if remember and decision == "deny":
            store.store(key, "deny", time.time() + cfg.remember_seconds, label)
        _write_state("deny")
        log(
            f"DENY ({decision}) user={request.invoking_user} service={request.service} "
            f"target={request.target_user} app={app_name} remember={remember and decision == 'deny'} "
            f"cmd={request.command[:300]!r}"
        )
        return 1

    log(
        f"unexpected UI decision {decision!r}, falling back to password: user={request.invoking_user} "
        f"service={request.service} app={app_name}",
        syslog.LOG_WARNING,
    )
    return 1


def gate_denied() -> int:
    return _gate_denied_state()


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv if argv is None else argv
    mode = argv[1] if len(argv) > 1 else ""
    try:
        if mode == "gate-prompt":
            return gate_prompt()
        if mode == "gate-denied":
            return gate_denied()
    except Exception as exc:  # never allow on unexpected errors; fall back to password
        log(f"internal error in {mode}: {exc!r}", syslog.LOG_ERR)
        return 1
    sys.stderr.write("usage: sumanager-pam gate-prompt|gate-denied\n")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
