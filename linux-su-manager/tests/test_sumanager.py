#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Tests for Linux SuManager: logic, dialog, PAM stack semantics and installer."""

from __future__ import annotations

import ctypes
import json
import os
import pwd
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import time
import unittest

os.environ["QT_QPA_PLATFORM"] = "offscreen"
os.environ.pop("QT_QPA_PLATFORMTHEME", None)

TESTS_DIR = os.path.dirname(os.path.abspath(__file__))
PROJECT_DIR = os.path.dirname(TESTS_DIR)
SRC_DIR = os.path.join(PROJECT_DIR, "src")
sys.path.insert(0, SRC_DIR)

import sumanager_common as common  # noqa: E402
import sumanager_install as installer  # noqa: E402
import sumanager_pam as pam_helper  # noqa: E402
import sumanager_ui as ui  # noqa: E402


def _non_root_name() -> str:
    """Return an existing non-root account name for target-user tests."""
    if os.getuid() != 0:
        return pwd.getpwuid(os.getuid()).pw_name
    for name in ("nobody", "daemon", "bin"):
        try:
            if pwd.getpwnam(name).pw_uid != 0:
                return name
        except KeyError:
            pass
    raise unittest.SkipTest("no non-root user account available for this test")


def _write_stat(proc_root: str, pid: int, comm: str, ppid: int, starttime: int = 100) -> None:
    base = os.path.join(proc_root, str(pid))
    os.makedirs(base, exist_ok=True)
    # fields after ") ": state(rest[0]), ppid(rest[1]), ... starttime(rest[19])
    tokens = ["S", str(ppid)] + ["0"] * 17 + [str(starttime)] + ["0"] * 5
    with open(os.path.join(base, "stat"), "w", encoding="utf-8") as handle:
        handle.write(f"{pid} ({comm}) " + " ".join(tokens) + "\n")


def _write_proc(
    proc_root: str,
    pid: int,
    comm: str,
    ppid: int,
    argv: list[str],
    exe: str,
    starttime: int = 100,
    sessionid: str = "7",
    loginuid: str = "1000",
) -> None:
    _write_stat(proc_root, pid, comm, ppid, starttime)
    base = os.path.join(proc_root, str(pid))
    with open(os.path.join(base, "cmdline"), "wb") as handle:
        handle.write(b"\0".join(arg.encode() for arg in argv) + b"\0")
    if exe:
        exe_link = os.path.join(base, "exe")
        if os.path.lexists(exe_link):
            os.unlink(exe_link)
        os.symlink(exe, exe_link)
    with open(os.path.join(base, "sessionid"), "w", encoding="utf-8") as handle:
        handle.write(sessionid)
    with open(os.path.join(base, "loginuid"), "w", encoding="utf-8") as handle:
        handle.write(loginuid)


class ProcAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.proc_root = os.path.join(self.tmp.name, "proc")
        os.makedirs(self.proc_root)
        _write_proc(self.proc_root, 100, "lxqt-session", 1, ["/usr/bin/lxqt-session"], "/usr/bin/lxqt-session", 50)
        _write_proc(self.proc_root, 200, "lxterminal", 100, ["lxterminal"], "/usr/bin/lxterminal", 60)
        _write_proc(self.proc_root, 250, "bash", 200, ["bash"], "/usr/bin/bash", 70)
        _write_proc(self.proc_root, 300, "su", 250, ["su", "-c", "id"], "/usr/bin/su", 80)

    def tearDown(self):
        self.tmp.cleanup()

    def test_su_request_analysis_and_key(self):
        request, reason = common.analyze_request("su", "root", 1000, "alice", 300, self.proc_root)
        self.assertEqual(reason, "ok")
        self.assertIsNotNone(request)
        self.assertEqual(request.service_group, "su")
        self.assertEqual(request.target_user, "root")
        self.assertEqual(request.requester["comm"], "lxterminal")
        self.assertEqual([a["comm"] for a in request.ancestors], ["bash", "lxterminal", "lxqt-session"])
        self.assertEqual(request.command, "su -c id")
        self.assertEqual(request.grant_key(), request.grant_key())
        key1 = request.grant_key()

        payload = request.to_ui(30, 300)
        self.assertEqual(
            [c["name"] for c in payload["chain"]], ["lxqt-session", "lxterminal", "bash", "su"]
        )
        self.assertEqual(payload["command"], "su -c id")
        self.assertEqual(payload["app"]["name"], "lxterminal")
        self.assertEqual(payload["timeout"], 30)
        self.assertEqual(payload["remember_seconds"], 300)

        # Different exact command -> different grant key.
        _write_proc(self.proc_root, 300, "su", 250, ["su", "-c", "whoami"], "/usr/bin/su", 80)
        other, _ = common.analyze_request("su", "root", 1000, "alice", 300, self.proc_root)
        self.assertNotEqual(key1, other.grant_key())

    def test_sudo_request_analysis(self):
        request, reason = common.analyze_request("sudo", "alice", 1000, "alice", 300, self.proc_root)
        self.assertEqual(reason, "ok")
        self.assertEqual(request.service_group, "sudo")
        self.assertEqual(request.target_user, "root")
        self.assertEqual(request.requester["comm"], "lxterminal")

    def test_fallbacks(self):
        non_root = _non_root_name()
        self.assertEqual(
            common.analyze_request("su", non_root, 1000, non_root, 300, self.proc_root)[1],
            "non-root-target",
        )
        self.assertIsNone(common.analyze_request("su", "root", 0, "root", 300, self.proc_root)[0])
        self.assertEqual(common.analyze_request("login", "root", 1000, non_root, 300, self.proc_root)[1], "unsupported-service")
        self.assertEqual(common.analyze_request("su", "root", 1000, non_root, 999, self.proc_root)[1], "caller-unreadable")

    def test_proc_stat_comm_with_spaces_and_parens(self):
        _write_stat(self.proc_root, 400, "my (odd) app", 123, 456)
        info = common.read_proc_stat(400, self.proc_root)
        self.assertEqual(info["comm"], "my (odd) app")
        self.assertEqual(info["ppid"], 123)
        self.assertEqual(info["starttime"], 456)

    def test_shell_wrapper_skipped_for_requester(self):
        _write_proc(self.proc_root, 500, "sh", 200, ["sh", "-c", "su -c id"], "/usr/bin/dash", 90)
        _write_proc(self.proc_root, 300, "su", 500, ["su", "--", "root"], "/usr/bin/su", 95)
        request, reason = common.analyze_request("su", "root", 1000, "alice", 300, self.proc_root)
        self.assertEqual(reason, "ok")
        self.assertEqual(request.requester["comm"], "lxterminal")


class ConfigAndGrantTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmp.cleanup()

    def test_config_parsing_and_clamping(self):
        path = os.path.join(self.tmp.name, "sumanager.conf")
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("[general]\ntimeout = 12\nremember_seconds = 5000\nenabled_services = su, SUDO\n")
        cfg = common.load_config(path)
        self.assertEqual(cfg.timeout, 12)
        self.assertEqual(cfg.remember_seconds, 900)
        self.assertEqual(cfg.enabled_services, ("su", "sudo"))
        with open(path, "w", encoding="utf-8") as handle:
            handle.write("[general]\ntimeout = nope\nremember_seconds = -4\n")
        cfg = common.load_config(path)
        self.assertEqual(cfg.timeout, 30)
        self.assertEqual(cfg.remember_seconds, 0)
        self.assertEqual(common.load_config(os.path.join(self.tmp.name, "missing.conf")).remember_seconds, 300)

    def test_grant_store_roundtrip_expiry_and_permissions(self):
        directory = common.ensure_secure_dir(os.path.join(self.tmp.name, "run"), os.getuid())
        store = common.GrantStore(directory)
        now = time.time()
        self.assertIsNone(store.lookup("key", now))
        store.store("key-allow", "allow", now + 100, "su -c id")
        store.store("key-deny", "deny", now + 100, "su -c rm")
        self.assertEqual(store.lookup("key-allow", now + 10), "allow")
        self.assertEqual(store.lookup("key-deny", now + 10), "deny")
        self.assertEqual(len(store.list_active(now + 10)), 2)
        self.assertIsNone(store.lookup("key-allow", now + 150))
        self.assertEqual(store.list_active(now + 150), {})
        self.assertEqual(stat.S_IMODE(os.stat(store.path).st_mode), 0o600)
        store.clear()
        self.assertEqual(store.list_active(now), {})
        with self.assertRaises(ValueError):
            store.store("x", "maybe", now + 10)

    def test_ensure_secure_dir_rejects_wrong_mode_and_fixes_it(self):
        path = os.path.join(self.tmp.name, "private")
        os.mkdir(path, 0o755)
        common.ensure_secure_dir(path, os.getuid())
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o700)


class PamHelperTests(unittest.TestCase):
    """Exercise the real PAM helper in unprivileged (development) mode."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.state_dir = os.path.join(self.tmp.name, "run")
        self.config_path = os.path.join(self.tmp.name, "sumanager.conf")
        with open(self.config_path, "w", encoding="utf-8") as handle:
            handle.write(
                "[general]\ntimeout = 30\nremember_seconds = 300\n"
                "enabled_services = su, su-l, sudo, sudo-i\n"
            )
        self.helper = os.path.join(SRC_DIR, "sumanager_pam.py")
        self.old_env = {k: os.environ.get(k) for k in ("SUMANAGER_STATE_DIR", "SUMANAGER_CONFIG")}

    def tearDown(self):
        for key, value in self.old_env.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value
        self.tmp.cleanup()

    def _run(self, mode: str, service: str = "su", user: str = "root", extra_env: dict | None = None):
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "SUMANAGER_STATE_DIR": self.state_dir,
            "SUMANAGER_CONFIG": self.config_path,
            "PAM_SERVICE": service,
            "PAM_USER": user,
            "PAM_TYPE": "auth",
        }
        if extra_env:
            env.update(extra_env)
        return subprocess.run(
            [sys.executable, "-I", self.helper, mode],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
        )

    def test_non_root_target_and_unsupported_service_fall_back(self):
        result = self._run("gate-prompt", service="su", user=_non_root_name())
        self.assertEqual(result.returncode, 1)
        result = self._run("gate-prompt", service="login", user="root")
        self.assertEqual(result.returncode, 1)
        result = self._run("gate-denied")
        self.assertEqual(result.returncode, 1)

    def test_no_display_falls_back_to_password(self):
        result = self._run("gate-prompt", service="su", user="root")
        self.assertEqual(result.returncode, 1)

    def test_trusted_display_discovery_ignores_requester_env(self):
        """Root-mode discovery must use logind, not the caller's DISPLAY."""
        real_geteuid = os.geteuid
        old_display = os.environ.get("DISPLAY")
        try:
            os.environ["DISPLAY"] = ":99"  # spoofed value in the requester env
            os.geteuid = lambda: 0
            env = pam_helper.discover_ui_env(os.getuid())
        finally:
            os.geteuid = real_geteuid
            if old_display is None:
                os.environ.pop("DISPLAY", None)
            else:
                os.environ["DISPLAY"] = old_display
        if env is None:
            self.skipTest("no active local graphical session reported by logind")
        self.assertNotEqual(env.get("DISPLAY"), ":99")
        self.assertRegex(env.get("DISPLAY", ""), r"^:[0-9]+(\.[0-9]+)?$")
        self.assertEqual(env.get("QT_QPA_PLATFORM"), "xcb")
        self.assertNotIn("QT_QPA_PLATFORMTHEME", env)
        xauth = env.get("XAUTHORITY")
        if xauth:
            self.assertTrue(pam_helper._safe_owned_file(xauth, os.getuid()))

    def test_remembered_grants_skip_dialog(self):
        os.environ["SUMANAGER_STATE_DIR"] = self.state_dir
        os.environ["SUMANAGER_CONFIG"] = self.config_path
        # The helper's parent is this test process, so its request is ours.
        request, reason = common.analyze_request(
            "su", "root", os.getuid(), pwd.getpwuid(os.getuid()).pw_name, os.getpid()
        )
        self.assertEqual(reason, "ok")
        store = common.GrantStore(common.runtime_dir())
        key = request.grant_key()

        store.store(key, "allow", time.time() + 300, "test allow")
        self.assertEqual(self._run("gate-prompt").returncode, 0)
        # gate-denied consumes the pending "allow" state and does not deny.
        self.assertEqual(self._run("gate-denied").returncode, 1)
        self.assertEqual(self._run("gate-denied").returncode, 1)

        self._clear_state_files()
        store.store(key, "deny", time.time() + 300, "test deny")
        self.assertEqual(self._run("gate-prompt").returncode, 1)
        # Retry in the same caller process stays denied without a new dialog.
        self.assertEqual(self._run("gate-prompt").returncode, 1)
        self.assertEqual(self._run("gate-denied").returncode, 0)
        # gate-denied latches the denial for this caller process.
        self.assertEqual(self._run("gate-denied").returncode, 0)

        self._clear_state_files()
        store.clear()
        # No grant, no DISPLAY -> password fallback, no deny state recorded.
        self.assertEqual(self._run("gate-prompt").returncode, 1)
        self.assertEqual(self._run("gate-denied").returncode, 1)

    def _clear_state_files(self):
        state_dir = os.path.join(self.state_dir, "state")
        if os.path.isdir(state_dir):
            for name in os.listdir(state_dir):
                path = os.path.join(state_dir, name)
                if os.path.isfile(path):
                    os.unlink(path)


class PamHelperUiFlowTests(unittest.TestCase):
    """Full gate-prompt -> sumanager-ui (stub) -> decision/state flow in dev mode."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = self.tmp.name
        for name in ("sumanager_pam.py", "sumanager_common.py"):
            shutil.copy2(os.path.join(SRC_DIR, name), os.path.join(self.dir, name))
        self.state_dir = os.path.join(self.dir, "run")
        self.config_path = os.path.join(self.dir, "sumanager.conf")
        self.log_path = os.path.join(self.dir, "ui-calls.jsonl")
        with open(self.config_path, "w", encoding="utf-8") as handle:
            handle.write(
                "[general]\ntimeout = 30\nremember_seconds = 300\n"
                "enabled_services = su, su-l, sudo, sudo-i\n"
            )
        self.stub = os.path.join(self.dir, "sumanager-ui")
        self.set_ui("allow", False)

    def tearDown(self):
        self.tmp.cleanup()

    def set_ui(self, decision: str, remember: bool, mode: str = "normal") -> None:
        script = (
            "import json, os, sys\n"
            "raw = sys.stdin.read()\n"
            f"with open({self.log_path!r}, 'a', encoding='utf-8') as h:\n"
            "    h.write(json.dumps({'payload': json.loads(raw), 'env': sorted(os.environ)}) + '\\n')\n"
            f"if {mode!r} == 'exit':\n"
            "    sys.stderr.write('simulated crash\\n')\n"
            "    raise SystemExit(3)\n"
            f"if {mode!r} == 'garbage':\n"
            "    print('not-json')\n"
            "    raise SystemExit(0)\n"
            f"print(json.dumps({{'decision': {decision!r}, 'remember': {remember!r}}}))\n"
        )
        with open(self.stub, "w", encoding="utf-8") as handle:
            handle.write(script)
        os.chmod(self.stub, 0o755)

    def ui_calls(self) -> list[dict]:
        if not os.path.exists(self.log_path):
            return []
        with open(self.log_path, encoding="utf-8") as handle:
            return [json.loads(line) for line in handle if line.strip()]

    def reset(self) -> None:
        for path in (self.log_path,):
            if os.path.exists(path):
                os.unlink(path)
        state_dir = os.path.join(self.state_dir, "state")
        if os.path.isdir(state_dir):
            for name in os.listdir(state_dir):
                os.unlink(os.path.join(state_dir, name))

    def run_helper(self, mode: str, service: str = "su", user: str = "root") -> subprocess.CompletedProcess:
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "SUMANAGER_STATE_DIR": self.state_dir,
            "SUMANAGER_CONFIG": self.config_path,
            "SUMANAGER_SECRET": "must-not-leak",
            "DISPLAY": ":97",
            "PAM_SERVICE": service,
            "PAM_USER": user,
            "PAM_TYPE": "auth",
        }
        return subprocess.run(
            [sys.executable, "-I", os.path.join(self.dir, "sumanager_pam.py"), mode],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
        )

    def expected_key(self, service: str = "su"):
        request, reason = common.analyze_request(
            service, "root", os.getuid(), pwd.getpwuid(os.getuid()).pw_name, os.getpid()
        )
        self.assertEqual(reason, "ok")
        return request.grant_key()

    def test_ui_allow_deny_timeout_and_sanitized_environment(self):
        os.environ["SUMANAGER_STATE_DIR"] = self.state_dir
        os.environ["SUMANAGER_CONFIG"] = self.config_path
        try:
            store = common.GrantStore(common.runtime_dir())
            key = self.expected_key()

            # Allow without remember: pass, no grant stored, payload correct.
            self.assertEqual(self.run_helper("gate-prompt").returncode, 0)
            self.assertEqual(self.run_helper("gate-denied").returncode, 1)
            self.assertIsNone(store.lookup(key))
            calls = self.ui_calls()
            self.assertEqual(len(calls), 1)
            payload = calls[0]["payload"]
            self.assertEqual(payload["service"], "su")
            self.assertEqual(payload["target_user"], "root")
            self.assertEqual(payload["command"], shlex.join(common.read_proc_info(os.getpid())["argv"]))
            self.assertTrue(payload["app"]["name"])
            self.assertTrue(payload["app"]["exe"])
            self.assertEqual(payload["timeout"], 30)
            self.assertEqual(payload["remember_seconds"], 300)
            self.assertGreaterEqual(len(payload["chain"]), 1)
            # The GUI must not inherit PAM/state variables or other secrets.
            env_keys = set(calls[0]["env"])
            for forbidden in ("SUMANAGER_STATE_DIR", "SUMANAGER_CONFIG", "SUMANAGER_SECRET", "PAM_SERVICE", "PAM_USER"):
                self.assertNotIn(forbidden, env_keys)
            self.assertIn("DISPLAY", env_keys)

            # Deny with remember: deny, credential refused, choice remembered.
            self.reset()
            self.set_ui("deny", True)
            self.assertEqual(self.run_helper("gate-prompt").returncode, 1)
            self.assertEqual(self.run_helper("gate-denied").returncode, 0)
            self.assertEqual(store.lookup(key), "deny")
            self.assertEqual(len(self.ui_calls()), 1)

            # Same app + command within the remember window: no dialog, denied.
            self.reset()
            self.set_ui("allow", False)
            self.assertEqual(self.run_helper("gate-prompt").returncode, 1)
            self.assertEqual(len(self.ui_calls()), 0)
            self.assertEqual(self.run_helper("gate-denied").returncode, 0)

            # A different command (or service) is not covered by the remembered deny.
            key_sudo = self.expected_key("sudo")
            self.assertEqual(store.lookup(key_sudo), None)

            # Allow with remember: no dialog on next identical request.
            store.clear()
            self.reset()
            self.set_ui("allow", True)
            self.assertEqual(self.run_helper("gate-prompt").returncode, 0)
            self.assertEqual(self.run_helper("gate-denied").returncode, 1)
            self.assertEqual(store.lookup(key), "allow")
            self.reset()
            self.set_ui("deny", False)
            self.assertEqual(self.run_helper("gate-prompt").returncode, 0)
            self.assertEqual(self.run_helper("gate-denied").returncode, 1)
            self.assertEqual(len(self.ui_calls()), 0)

            # Timeout is a deny but is never remembered, even if remember=true.
            store.clear()
            self.reset()
            self.set_ui("timeout", True)
            self.assertEqual(self.run_helper("gate-prompt").returncode, 1)
            self.assertEqual(self.run_helper("gate-denied").returncode, 0)
            self.assertIsNone(store.lookup(key))
            self.assertEqual(len(self.ui_calls()), 1)
        finally:
            os.environ.pop("SUMANAGER_STATE_DIR", None)
            os.environ.pop("SUMANAGER_CONFIG", None)

    def test_ui_crash_or_garbage_falls_back_to_password_without_deny(self):
        for mode in ("exit", "garbage"):
            self.reset()
            self.set_ui("allow", False, mode=mode)
            self.assertEqual(self.run_helper("gate-prompt").returncode, 1)
            # No "deny" state was recorded, so gate-denied must not reject.
            self.assertEqual(self.run_helper("gate-denied").returncode, 1)
            self.assertEqual(len(self.ui_calls()), 1)

    def test_no_display_does_not_record_deny(self):
        env = {
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "SUMANAGER_STATE_DIR": self.state_dir,
            "SUMANAGER_CONFIG": self.config_path,
            "PAM_SERVICE": "su",
            "PAM_USER": "root",
            "PAM_TYPE": "auth",
        }
        result = subprocess.run(
            [sys.executable, "-I", os.path.join(self.dir, "sumanager_pam.py"), "gate-prompt"],
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 1)
        self.assertEqual(self.run_helper("gate-denied").returncode, 1)
        self.assertEqual(self.ui_calls(), [])

    def test_su_l_service_is_gated(self):
        os.environ["SUMANAGER_STATE_DIR"] = self.state_dir
        os.environ["SUMANAGER_CONFIG"] = self.config_path
        try:
            self.set_ui("allow", False)
            result = self.run_helper("gate-prompt", service="su-l", user="root")
            self.assertEqual(result.returncode, 0, result.stderr)
            calls = self.ui_calls()
            self.assertEqual(len(calls), 1)
            self.assertEqual(calls[0]["payload"]["service"], "su-l")
            self.assertEqual(calls[0]["payload"]["service_group"], "su")
            self.assertEqual(self.run_helper("gate-denied").returncode, 1)
        finally:
            os.environ.pop("SUMANAGER_STATE_DIR", None)
            os.environ.pop("SUMANAGER_CONFIG", None)


class UiDialogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.app = ui._create_app()

    def _dialog(self, **overrides):
        payload = ui.build_demo_payload()
        payload.update(overrides)
        return ui.PermissionDialog(payload)

    def test_allow_and_remember(self):
        dlg = self._dialog()
        dlg.allow_btn.click()
        self.assertEqual(dlg.result_payload(), {"decision": "allow", "remember": False})

        dlg = self._dialog()
        dlg.remember_cb.setChecked(True)
        dlg.allow_btn.click()
        self.assertEqual(dlg.result_payload(), {"decision": "allow", "remember": True})

    def test_deny_and_remember(self):
        dlg = self._dialog()
        dlg.deny_btn.click()
        self.assertEqual(dlg.result_payload(), {"decision": "deny", "remember": False})

        dlg = self._dialog()
        dlg.remember_cb.setChecked(True)
        dlg.deny_btn.click()
        self.assertEqual(dlg.result_payload(), {"decision": "deny", "remember": True})

    def test_escape_and_close_never_remember(self):
        dlg = self._dialog()
        dlg.remember_cb.setChecked(True)
        dlg.reject()
        self.assertEqual(dlg.result_payload(), {"decision": "deny", "remember": False})

        dlg = self._dialog()
        dlg.remember_cb.setChecked(True)
        dlg.show()
        self.app.processEvents()
        dlg.close()
        self.app.processEvents()
        self.assertEqual(dlg.result_payload(), {"decision": "deny", "remember": False})

    def test_timeout_auto_denies_without_remember(self):
        from PyQt6.QtTest import QTest

        dlg = self._dialog(timeout=1)
        dlg.remember_cb.setChecked(True)
        dlg.show()
        QTest.qWait(1400)
        self.assertEqual(dlg.result_payload(), {"decision": "timeout", "remember": False})

    def test_remember_hidden_when_disabled_and_countdown_label(self):
        dlg = self._dialog(timeout=30, remember_seconds=0)
        dlg.show()
        self.app.processEvents()
        self.assertFalse(dlg.remember_cb.isVisible())
        self.assertIn("秒后自动拒绝", dlg.countdown_label.text())
        dlg.close()

    def test_payload_sanitizing(self):
        payload = {
            "service": "su\n",
            "service_group": "su",
            "invoking_user": "alice",
            "target_user": "root",
            "app": {"name": "<b>evil</b>\nname", "pid": "12", "argv": ["app", "arg\x1b[31m"]},
            "command": "su -c 'id'\nrm -rf /",
            "chain": [{"name": "bash\n", "pid": 1}],
            "timeout": 9999,
            "remember_seconds": 5000,
        }
        cleaned = ui.normalize_payload(payload)
        self.assertEqual(cleaned["timeout"], 600)
        self.assertEqual(cleaned["remember_seconds"], 900)
        self.assertNotIn("\n", cleaned["app"]["name"])
        self.assertNotIn("\x1b", cleaned["app"]["argv"][1])
        self.assertNotIn("\n", cleaned["command"])
        self.assertEqual(cleaned["chain"][0]["name"], "bash")

    def test_long_command_does_not_explode_layout(self):
        dlg = self._dialog(command="su -c '" + "x" * 380 + "'")
        dlg.show()
        self.app.processEvents()
        self.assertLess(dlg.height(), 700)
        self.assertGreater(dlg.width(), 500)
        dlg.close()


class PamStackTests(unittest.TestCase):
    """Run real libpam against stub helpers with Linux SuManager's control syntax."""

    @classmethod
    def setUpClass(cls):
        cls.lib = ctypes.CDLL("libpam.so.0")
        cls.conv_type = ctypes.CFUNCTYPE(
            ctypes.c_int,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
        )

        def _conv(num_msg, msg, resp, data):
            return 19  # PAM_CONV_ERR

        cls.callback = cls.conv_type(_conv)

        class PamConv(ctypes.Structure):
            _fields_ = [("conv", cls.conv_type), ("appdata_ptr", ctypes.c_void_p)]

        cls.PamConv = PamConv
        cls.lib.pam_start_confdir.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(PamConv),
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        cls.lib.pam_start_confdir.restype = ctypes.c_int
        cls.lib.pam_authenticate.argtypes = [ctypes.c_void_p, ctypes.c_int]
        cls.lib.pam_authenticate.restype = ctypes.c_int
        cls.lib.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
        cls.lib.pam_end.restype = ctypes.c_int

    def _authenticate(self, confdir: str, service: str = "su", user: str = "root") -> int:
        pam_conv = self.PamConv(self.callback, None)
        handle = ctypes.c_void_p()
        rc = self.lib.pam_start_confdir(
            service.encode(), user.encode(), ctypes.byref(pam_conv), confdir.encode(), ctypes.byref(handle)
        )
        if rc != 0:
            return rc
        try:
            return self.lib.pam_authenticate(handle, 0)
        finally:
            self.lib.pam_end(handle, 0)

    def _write_exe(self, path: str, content: str) -> None:
        with open(path, "w", encoding="utf-8") as handle:
            handle.write(content)
        os.chmod(path, 0o755)

    def test_allow_deny_and_fallback_control_flow(self):
        with tempfile.TemporaryDirectory() as tmp:
            confdir = os.path.join(tmp, "pam.d")
            os.makedirs(confdir)
            decision = os.path.join(tmp, "decision")
            marker = os.path.join(tmp, "fallback-ran")

            prompt = os.path.join(tmp, "stub-prompt")
            denied = os.path.join(tmp, "stub-denied")
            fallback = os.path.join(tmp, "stub-fallback")
            self._write_exe(prompt, f'#!/bin/sh\n[ "$(cat "{decision}" 2>/dev/null)" = "allow" ] && exit 0\nexit 1\n')
            self._write_exe(
                denied,
                f'#!/bin/sh\nif [ "$(cat "{decision}" 2>/dev/null)" = "deny" ]; then\n'
                f'  rm -f "{decision}"\n  exit 0\nfi\nexit 1\n',
            )
            self._write_exe(
                fallback,
                f'#!/bin/sh\necho fallback > "{marker}"\nrm -f "{decision}"\nexit 0\n',
            )
            with open(os.path.join(confdir, "su"), "w", encoding="utf-8") as handle:
                handle.write(
                    "# test config mirroring Linux SuManager's PAM block\n"
                    f"auth [success=done default=ignore] pam_exec.so quiet {prompt}\n"
                    f"auth [success=die default=ignore] pam_exec.so quiet {denied}\n"
                    f"auth required pam_exec.so quiet {fallback}\n"
                )

            # Allow -> pam_exec exits 0 -> success=done stops the stack.
            with open(decision, "w", encoding="utf-8") as handle:
                handle.write("allow")
            self.assertEqual(self._authenticate(confdir), 0)
            self.assertFalse(os.path.exists(marker))
            # Second line did not run, so the decision file was not consumed.
            self.assertTrue(os.path.exists(decision))

            # Deny -> prompt fails (ignored), denied helper succeeds -> success=die.
            os.unlink(marker) if os.path.exists(marker) else None
            with open(decision, "w", encoding="utf-8") as handle:
                handle.write("deny")
            rc = self._authenticate(confdir)
            self.assertNotEqual(rc, 0)
            self.assertFalse(os.path.exists(marker))
            self.assertFalse(os.path.exists(decision))

            # No decision (headless / internal failure) -> fall back to password.
            if os.path.exists(decision):
                os.unlink(decision)
            self.assertEqual(self._authenticate(confdir), 0)
            self.assertTrue(os.path.exists(marker))

    def test_pam_exec_exports_pam_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            confdir = os.path.join(tmp, "pam.d")
            os.makedirs(confdir)
            env_out = os.path.join(tmp, "env.txt")
            dump = os.path.join(tmp, "dump-env")
            self._write_exe(dump, f'#!/bin/sh\n/usr/bin/env > "{env_out}"\nexit 1\n')
            with open(os.path.join(confdir, "su"), "w", encoding="utf-8") as handle:
                handle.write(
                    f"auth optional pam_exec.so quiet {dump}\n"
                    "auth required pam_permit.so\n"
                )
            self.assertEqual(self._authenticate(confdir, "su", "root"), 0)
            with open(env_out, encoding="utf-8") as handle:
                text = handle.read()
            self.assertIn("PAM_SERVICE=su", text)
            self.assertIn("PAM_USER=root", text)
            self.assertIn("PAM_TYPE=auth", text)


class InstallerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = os.path.join(self.tmp.name, "fakeroot")
        shutil.copytree("/etc/pam.d", os.path.join(self.root, "etc", "pam.d"), symlinks=True)
        self.originals = {}
        for service in ("su", "sudo", "sudo-i"):
            path = os.path.join(self.root, "etc", "pam.d", service)
            if os.path.isfile(path):
                # The host system may already have Linux SuManager installed; start
                # from the clean pre-install content for every test.
                with open(path, encoding="utf-8") as handle:
                    original = installer.strip_sumanager_block(handle.read())
                with open(path, "w", encoding="utf-8") as handle:
                    handle.write(original)
                self.originals[service] = original
        self.installer = os.path.join(SRC_DIR, "sumanager_install.py")

    def tearDown(self):
        self.tmp.cleanup()

    def _run(self, *args: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            [sys.executable, "-I", self.installer, "--root", self.root, *args],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=60,
        )

    def _pam(self, service: str) -> str:
        with open(os.path.join(self.root, "etc", "pam.d", service), encoding="utf-8") as handle:
            return handle.read()

    def _libdir(self) -> str:
        return os.path.join(self.root, "usr", "local", "lib", "sumanager")

    def test_install_idempotent_status_and_uninstall(self):
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("安装完成", result.stdout)

        for name in ("sumanager-pam", "sumanager-ui", "sumanager_common.py"):
            path = os.path.join(self._libdir(), name)
            self.assertTrue(os.path.isfile(path), path)
        self.assertEqual(stat.S_IMODE(os.stat(os.path.join(self._libdir(), "sumanager-pam")).st_mode), 0o755)
        with open(os.path.join(self.root, "etc", "sumanager", "sumanager.conf"), encoding="utf-8") as handle:
            self.assertIn("[general]", handle.read())
        self.assertTrue(os.path.isfile(os.path.join(self.root, "etc", "tmpfiles.d", "sumanager.conf")))

        for service, original in self.originals.items():
            patched = self._pam(service)
            self.assertEqual(patched.count("# BEGIN sumanager"), 1)
            self.assertEqual(patched.count("# END sumanager"), 1)
            self.assertEqual(patched, installer.patch_pam_text(original))
            block_pos = patched.index("# BEGIN sumanager")
            include_pos = patched.index("@include common-auth")
            self.assertLess(block_pos, include_pos)

        backups = [
            d for d in os.listdir(os.path.join(self.root, "etc", "sumanager")) if d.startswith("pam-backup-")
        ]
        self.assertEqual(len(backups), 1)
        backup_su = os.path.join(self.root, "etc", "sumanager", backups[0], "su")
        with open(backup_su, encoding="utf-8") as handle:
            self.assertEqual(handle.read(), self.originals["su"])

        # Re-running must not duplicate the block or create another backup.
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        for service in self.originals:
            self.assertEqual(self._pam(service).count("# BEGIN sumanager"), 1)
        backups_after = [
            d for d in os.listdir(os.path.join(self.root, "etc", "sumanager")) if d.startswith("pam-backup-")
        ]
        self.assertEqual(len(backups_after), 1)

        status = self._run("--status")
        self.assertEqual(status.returncode, 0, status.stderr)
        self.assertIn("已接入", status.stdout)
        self.assertIn("timeout=30s", status.stdout)

        result = self._run("--uninstall")
        self.assertEqual(result.returncode, 0, result.stderr)
        for service, original in self.originals.items():
            self.assertEqual(self._pam(service), original)
        self.assertFalse(os.path.exists(self._libdir()))
        self.assertFalse(os.path.exists(os.path.join(self.root, "etc", "tmpfiles.d", "sumanager.conf")))

    def test_su_only_leaves_sudo_untouched(self):
        result = self._run("--su-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._pam("su").count("# BEGIN sumanager"), 1)
        for service in ("sudo", "sudo-i"):
            if service in self.originals:
                self.assertEqual(self._pam(service), self.originals[service])
        result = self._run("--uninstall")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self._pam("su"), self.originals["su"])

    def test_missing_pam_services_are_skipped_or_reported(self):
        sudo_i = os.path.join(self.root, "etc", "pam.d", "sudo-i")
        if os.path.exists(sudo_i):
            os.unlink(sudo_i)
        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("跳过不存在的: sudo-i", result.stdout)
        self.assertEqual(self._pam("su").count("# BEGIN sumanager"), 1)
        self.assertEqual(self._pam("sudo").count("# BEGIN sumanager"), 1)
        backups = [
            d for d in os.listdir(os.path.join(self.root, "etc", "sumanager")) if d.startswith("pam-backup-")
        ]
        self.assertEqual(len(backups), 1)
        self.assertEqual(
            sorted(os.listdir(os.path.join(self.root, "etc", "sumanager", backups[0]))),
            ["README.txt", "su", "sudo"],
        )

        # Removing every target must fail instead of silently doing nothing.
        os.unlink(os.path.join(self.root, "etc", "pam.d", "su"))
        os.unlink(os.path.join(self.root, "etc", "pam.d", "sudo"))
        result = self._run("--su-only")
        self.assertEqual(result.returncode, 1)
        self.assertIn("找不到可接入的 PAM 配置文件", result.stderr)

    def test_upgrade_backup_never_contains_sumanager_block(self):
        self.assertEqual(self._run().returncode, 0)
        # Simulate a PAM file patched by an older/different Linux SuManager block.
        su_path = os.path.join(self.root, "etc", "pam.d", "su")
        old_style = self._pam("su").replace("pam_exec.so quiet ", "pam_exec.so quiet seteuid ")
        with open(su_path, "w", encoding="utf-8") as handle:
            handle.write(old_style)

        result = self._run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn("seteuid", self._pam("su"))
        self.assertEqual(self._pam("su").count("# BEGIN sumanager"), 1)
        self.assertEqual(self._pam("sudo"), installer.patch_pam_text(self.originals["sudo"]))

        backups = sorted(
            d for d in os.listdir(os.path.join(self.root, "etc", "sumanager")) if d.startswith("pam-backup-")
        )
        self.assertEqual(len(backups), 2)
        newest = os.path.join(self.root, "etc", "sumanager", backups[-1])
        self.assertEqual(sorted(os.listdir(newest)), ["README.txt", "su"])
        with open(os.path.join(newest, "su"), encoding="utf-8") as handle:
            backed_up_su = handle.read()
        self.assertEqual(backed_up_su, self.originals["su"])
        self.assertNotIn("sumanager", backed_up_su)
        with open(os.path.join(newest, "README.txt"), encoding="utf-8") as handle:
            readme = handle.read()
        self.assertIn(f"{newest}/su /etc/pam.d/su", readme)
        self.assertNotIn("/sudo ", readme)

    def test_patch_text_errors_and_strips_old_block(self):
        with self.assertRaises(installer.InstallError):
            installer.patch_pam_text("auth required pam_unix.so\n")
        once = installer.patch_pam_text(self.originals["su"])
        self.assertEqual(installer.patch_pam_text(once), once)
        self.assertEqual(installer.strip_sumanager_block(once), self.originals["su"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
