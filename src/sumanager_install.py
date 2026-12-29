#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Linux SuManager installer, uninstaller and status tool.

Usage (normally via ./install.sh):
    sudo ./install.sh                 # install and gate su, sudo and sudo-i
    sudo ./install.sh --su-only       # only gate su / su-l
    sudo ./install.sh --uninstall     # remove PAM hooks and installed helpers
    sudo ./install.sh --status        # show installation and active grants
    ./install.sh --root /tmp/fakeroot # test against an alternate root (no root needed)
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import pwd
import re
import shutil
import stat
import sys
import tempfile
import time

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

import sumanager_common as common  # noqa: E402

INSTALL_DIR = common.INSTALL_DIR
CONFIG_DIR = "/etc/sumanager"
CONFIG_FILE = CONFIG_DIR + "/sumanager.conf"
TMPFILES_FILE = "/etc/tmpfiles.d/sumanager.conf"
PAM_HELPER = common.PAM_HELPER
BEGIN_MARK = "# BEGIN sumanager (managed by sumanager installer)"
END_MARK = "# END sumanager (managed by sumanager installer)"
PAM_BLOCK = (
    f"{BEGIN_MARK}\n"
    # NOTE: do NOT add the "seteuid" option here.  With "seteuid" pam_exec
    # calls setuid(geteuid()), making the real UID 0 as well, so the helper
    # can no longer tell which user asked.  Without it the helper inherits
    # the caller's real UID (the requesting user) and effective UID 0.
    f"auth [success=done default=ignore] pam_exec.so quiet {PAM_HELPER} gate-prompt\n"
    f"auth [success=die default=ignore] pam_exec.so quiet {PAM_HELPER} gate-denied\n"
    f"{END_MARK}\n"
)
TMPFILES_CONTENT = "d /run/sumanager 0700 root root -\n"
PAM_SERVICES_ALL = ("su", "sudo", "sudo-i")
INSTALLED_FILES = (
    ("sumanager_pam.py", "sumanager-pam", 0o755),
    ("sumanager_ui.py", "sumanager-ui", 0o755),
    ("sumanager_common.py", "sumanager_common.py", 0o644),
)
INCLUDE_COMMON_AUTH_RE = re.compile(r"^\s*(?:@include|include)\s+common-auth(?:\s|$)")


class InstallError(RuntimeError):
    pass


def prefix_paths(root: str | None):
    if root and os.path.abspath(root) != "/":
        prefix = os.path.abspath(root)
    else:
        prefix = ""

    def rp(path: str) -> str:
        return os.path.join(prefix, path.lstrip("/")) if prefix else path

    return prefix, rp


def require_privilege(prefix: str) -> None:
    if not prefix and os.geteuid() != 0:
        raise InstallError(
            "需要 root 权限才能修改 PAM 配置。请运行：\n"
            "    sudo ./install.sh\n"
            "或：sudo python3 src/sumanager_install.py"
        )


def read_text(path: str) -> str:
    with open(path, "r", encoding="utf-8") as handle:
        return handle.read()


def atomic_write(path: str, text: str, mode: int | None = None) -> None:
    """Atomically replace a file, preserving owner/mode when it exists."""
    directory = os.path.dirname(path) or "."
    os.makedirs(directory, exist_ok=True)
    existing = None
    try:
        existing = os.stat(path)
    except FileNotFoundError:
        pass
    fd, tmp_path = tempfile.mkstemp(prefix=".sumanager.", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        if existing is not None:
            os.chmod(tmp_path, stat.S_IMODE(existing.st_mode))
            if os.geteuid() == 0:
                try:
                    os.chown(tmp_path, existing.st_uid, existing.st_gid)
                except OSError:
                    pass
        elif mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def strip_sumanager_block(text: str) -> str:
    out: list[str] = []
    inside = False
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped.startswith("# BEGIN sumanager"):
            inside = True
            continue
        if stripped.startswith("# END sumanager"):
            inside = False
            continue
        if not inside:
            out.append(line)
    return "".join(out)


def patch_pam_text(text: str) -> str:
    clean = strip_sumanager_block(text)
    lines = clean.splitlines(keepends=True)
    index = None
    for i, line in enumerate(lines):
        if INCLUDE_COMMON_AUTH_RE.match(line):
            index = i
            break
    if index is None:
        raise InstallError("PAM 配置中找不到生效的 '@include common-auth' 行")
    if index > 0 and not lines[index - 1].endswith("\n"):
        lines[index - 1] += "\n"
    return "".join(lines[:index]) + PAM_BLOCK + "".join(lines[index:])


def pam_parse_check(confdir: str, services: list[str], user: str = "root") -> list[str]:
    """Use libpam's pam_start_confdir() to verify that edited config loads."""
    try:
        lib = ctypes.CDLL("libpam.so.0")
    except OSError:
        return []
    try:
        conv_type = ctypes.CFUNCTYPE(
            ctypes.c_int,
            ctypes.c_int,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
        )

        def _conv(num_msg, msg, resp, data):
            return 19  # PAM_CONV_ERR; never expected during config loading

        callback = conv_type(_conv)

        class PamConv(ctypes.Structure):
            _fields_ = [("conv", conv_type), ("appdata_ptr", ctypes.c_void_p)]

        pam_conv = PamConv(callback, None)
        lib.pam_start_confdir.argtypes = [
            ctypes.c_char_p,
            ctypes.c_char_p,
            ctypes.POINTER(PamConv),
            ctypes.c_char_p,
            ctypes.POINTER(ctypes.c_void_p),
        ]
        lib.pam_start_confdir.restype = ctypes.c_int
        lib.pam_end.argtypes = [ctypes.c_void_p, ctypes.c_int]
        lib.pam_end.restype = ctypes.c_int
    except AttributeError:
        return []

    problems: list[str] = []
    for service in services:
        if not os.path.isfile(os.path.join(confdir, service)):
            continue
        handle = ctypes.c_void_p()
        rc = lib.pam_start_confdir(
            service.encode(),
            user.encode(),
            ctypes.byref(pam_conv),
            confdir.encode(),
            ctypes.byref(handle),
        )
        if rc != 0:
            problems.append(f"{service}: pam_start_confdir 返回 {rc}")
        else:
            lib.pam_end(handle, 0)
    return problems


def check_pam_tree(pam_dir: str, services: list[str]) -> list[str]:
    if not os.path.isdir(pam_dir):
        return []
    user = pwd.getpwuid(os.getuid()).pw_name or "root"
    with tempfile.TemporaryDirectory(prefix="sumanager-pamcheck-") as temp_dir:
        copy_dir = os.path.join(temp_dir, "pam.d")
        shutil.copytree(pam_dir, copy_dir, symlinks=True)
        return pam_parse_check(copy_dir, services, user)


def unique_dir(base: str) -> str:
    candidate = base
    counter = 1
    while os.path.exists(candidate):
        candidate = f"{base}-{counter}"
        counter += 1
    return candidate


def install_file(src: str, dst: str, mode: int, running_as_root: bool) -> None:
    if not os.path.isfile(src):
        raise InstallError(f"缺少安装源文件：{src}")
    atomic_write(dst, read_text(src), mode=mode)
    os.chmod(dst, mode)
    if running_as_root:
        try:
            os.chown(dst, 0, 0)
        except OSError:
            pass


def do_install(args, prefix: str, rp) -> int:
    require_privilege(prefix)
    running_as_root = os.geteuid() == 0

    lib_dir = rp(INSTALL_DIR)
    os.makedirs(lib_dir, exist_ok=True)
    if running_as_root:
        os.chown(lib_dir, 0, 0)
        os.chmod(lib_dir, 0o755)
    for src_name, dst_name, mode in INSTALLED_FILES:
        install_file(os.path.join(HERE, src_name), os.path.join(lib_dir, dst_name), mode, running_as_root)

    config_path = rp(CONFIG_FILE)
    config_note = "保留现有配置"
    if not os.path.exists(config_path):
        os.makedirs(os.path.dirname(config_path), exist_ok=True)
        if running_as_root:
            os.chown(os.path.dirname(config_path), 0, 0)
            os.chmod(os.path.dirname(config_path), 0o755)
        atomic_write(config_path, common.default_config_text(), mode=0o644)
        config_note = "已创建默认配置"

    tmpfiles_path = rp(TMPFILES_FILE)
    os.makedirs(os.path.dirname(tmpfiles_path), exist_ok=True)
    atomic_write(tmpfiles_path, TMPFILES_CONTENT, mode=0o644)
    if not prefix:
        os.makedirs(common.RUNTIME_DIR, mode=0o700, exist_ok=True)
        os.chmod(common.RUNTIME_DIR, 0o700)
        if running_as_root:
            os.chown(common.RUNTIME_DIR, 0, 0)

    services = ["su"] if args.su_only else list(PAM_SERVICES_ALL)
    timestamp = time.strftime("%Y%m%d-%H%M%S")
    backup_dir = None
    backed_up: list[str] = []
    changed: list[tuple[str, str, str, str]] = []
    unchanged: list[str] = []
    skipped: list[str] = []

    missing = [s for s in services if not os.path.isfile(rp(f"/etc/pam.d/{s}"))]
    if len(missing) == len(services):
        raise InstallError(
            "找不到可接入的 PAM 配置文件（需要 /etc/pam.d/ 下的 "
            + "、".join(services)
            + "）"
        )
    for service in missing:
        skipped.append(service)

    for service in services:
        path = rp(f"/etc/pam.d/{service}")
        if service in skipped:
            continue
        original = read_text(path)
        # Never store a Linux SuManager-patched copy as the "original": a later
        # reinstall/upgrade must still back up the clean, pre-Linux SuManager file.
        clean_original = strip_sumanager_block(original)
        try:
            patched = patch_pam_text(original)
        except InstallError as exc:
            raise InstallError(f"{path}: {exc}") from exc
        if patched == original:
            unchanged.append(service)
            continue
        if backup_dir is None:
            backup_dir = unique_dir(rp(f"{CONFIG_DIR}/pam-backup-{timestamp}"))
            os.makedirs(backup_dir, mode=0o700, exist_ok=True)
            if running_as_root:
                os.chown(backup_dir, 0, 0)
        atomic_write(os.path.join(backup_dir, service), clean_original, mode=0o600)
        backed_up.append(service)
        changed.append((service, path, original, patched))

    if backup_dir is not None:
        atomic_write(
            os.path.join(backup_dir, "README.txt"),
            "Linux SuManager PAM backup\n"
            "===================\n"
            "These are the original PAM files before Linux SuManager was installed.\n"
            "To restore manually:\n"
            + "".join(f"  sudo cp {backup_dir}/{svc} /etc/pam.d/{svc}\n" for svc in backed_up)
            + "Or run: sudo ./install.sh --uninstall\n",
            mode=0o600,
        )

    written: list[tuple[str, str]] = []
    try:
        for service, path, original, patched in changed:
            atomic_write(path, patched)
            written.append((path, original))
        check_services = [s for s in services if os.path.isfile(rp(f"/etc/pam.d/{s}"))]
        problems = check_pam_tree(rp("/etc/pam.d"), check_services)
        if problems:
            raise InstallError("PAM 配置自检失败：" + "; ".join(problems))
    except BaseException:
        for path, original in written:
            try:
                atomic_write(path, original)
            except OSError:
                pass
        raise

    print("Linux SuManager 安装完成。")
    print(f"  程序目录:     {INSTALL_DIR}/")
    print(f"  配置文件:     {CONFIG_FILE}（{config_note}）")
    if args.su_only:
        print("  PAM 接入:     su（su 与 su -l/su-l 均覆盖；未接入 sudo）")
    else:
        print(f"  PAM 接入:     {', '.join(services)}")
    if unchanged:
        print(f"  已是最新:     {', '.join(unchanged)}")
    if skipped:
        print(f"  跳过不存在的: {', '.join(skipped)}")
    if backup_dir:
        print(f"  PAM 原文件已备份到: {backup_dir}")
    print()
    print("测试方法：先保持一个 root 终端，另开一个终端运行：")
    print("    su -c id")
    print("应弹出 Linux SuManager 窗口；点“允许”后以 root 执行，点“拒绝”则认证失败。")
    print("预览界面（不需要 root）：/usr/local/lib/sumanager/sumanager-ui --demo")
    print("卸载：sudo ./install.sh --uninstall")
    return 0


def do_uninstall(args, prefix: str, rp) -> int:
    require_privilege(prefix)
    running_as_root = os.geteuid() == 0
    timestamp = time.strftime("%Y%m%d-%H%M%S")
    removed_from: list[str] = []
    cleanup_dir = None
    for service in PAM_SERVICES_ALL:
        path = rp(f"/etc/pam.d/{service}")
        if not os.path.isfile(path):
            continue
        original = read_text(path)
        cleaned = strip_sumanager_block(original)
        if cleaned == original:
            continue
        if cleanup_dir is None:
            cleanup_dir = unique_dir(rp(f"{CONFIG_DIR}/pam-cleanup-{timestamp}"))
            os.makedirs(cleanup_dir, mode=0o700, exist_ok=True)
            if running_as_root:
                os.chown(cleanup_dir, 0, 0)
        atomic_write(os.path.join(cleanup_dir, service), original, mode=0o600)
        atomic_write(path, cleaned)
        removed_from.append(service)

    lib_dir = rp(INSTALL_DIR)
    if os.path.isdir(lib_dir):
        shutil.rmtree(lib_dir)
    tmpfiles_path = rp(TMPFILES_FILE)
    try:
        os.unlink(tmpfiles_path)
    except FileNotFoundError:
        pass
    if not prefix and os.path.isdir(common.RUNTIME_DIR):
        shutil.rmtree(common.RUNTIME_DIR, ignore_errors=True)

    print("Linux SuManager 已卸载。")
    if removed_from:
        print(f"  已移除 PAM 接入: {', '.join(removed_from)}")
        if cleanup_dir:
            print(f"  卸载前的 PAM 文件副本: {cleanup_dir}")
    else:
        print("  PAM 中没有发现 Linux SuManager 接入块。")
    print(f"  已删除程序目录: {INSTALL_DIR}/")
    print(f"  配置与 PAM 备份保留在: {CONFIG_DIR}/（如不再需要可手动删除）")
    return 0


def do_status(args, prefix: str, rp) -> int:
    print("Linux SuManager 状态")
    print("=============")
    wired = []
    for service in PAM_SERVICES_ALL:
        path = rp(f"/etc/pam.d/{service}")
        if not os.path.isfile(path):
            print(f"  PAM {service:<7}: 文件不存在")
            continue
        text = read_text(path)
        if BEGIN_MARK in text and PAM_HELPER in text:
            wired.append(service)
            print(f"  PAM {service:<7}: 已接入")
        else:
            print(f"  PAM {service:<7}: 未接入")
    lib_dir = rp(INSTALL_DIR)
    installed = all(os.path.isfile(os.path.join(lib_dir, name)) for _, name, _ in INSTALLED_FILES)
    print(f"  程序文件:       {'已安装' if installed else '未安装'} ({lib_dir}/)")
    config_path = rp(CONFIG_FILE)
    if os.path.isfile(config_path):
        cfg = common.load_config(config_path)
        print(
            f"  配置:           timeout={cfg.timeout}s, remember_seconds={cfg.remember_seconds}s, "
            f"enabled_services={', '.join(cfg.enabled_services) or '(空)'}"
        )
    else:
        print("  配置:           不存在（将使用默认值）")

    grants_path = rp(common.RUNTIME_DIR + "/grants.json")
    try:
        with open(grants_path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        now = time.time()
        grants = data.get("grants", {}) if isinstance(data, dict) else {}
        active = {
            key: value
            for key, value in grants.items()
            if isinstance(value, dict) and float(value.get("expires", 0)) > now
        }
        print(f"  活动授权:       {len(active)} 条")
        for _key, entry in sorted(active.items(), key=lambda item: item[1].get("expires", 0)):
            remaining = max(0, int(float(entry["expires"]) - now))
            print(
                f"    - {entry.get('action', '?'):<5} 剩余 {remaining:>3}s  "
                f"{entry.get('label', '')}"
            )
    except FileNotFoundError:
        print("  活动授权:       0 条")
    except (OSError, ValueError) as exc:
        print(f"  活动授权:       无法读取（{exc}；查看授权可能需要 root）")
    if not prefix:
        print()
        print(f"提示：当前用户 {pwd.getpwuid(os.getuid()).pw_name}，查看活动授权请用 sudo。")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="install.sh",
        description="Linux SuManager: 类 Android Root 管理器的 su/sudo 授权弹窗（适配 LXQt/X11，不依赖 Polkit）",
    )
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--uninstall", action="store_true", help="移除 PAM 接入并删除程序文件")
    action.add_argument("--status", action="store_true", help="查看安装状态与活动授权")
    parser.add_argument("--su-only", action="store_true", help="只拦截 su（含 su -l），不接入 sudo 和 sudo-i")
    parser.add_argument("--root", metavar="DIR", help="仅用于测试：操作以 DIR 为根的目录树")
    args = parser.parse_args(argv)

    prefix, rp = prefix_paths(args.root)
    try:
        if args.uninstall:
            return do_uninstall(args, prefix, rp)
        if args.status:
            return do_status(args, prefix, rp)
        return do_install(args, prefix, rp)
    except InstallError as exc:
        sys.stderr.write(f"错误：{exc}\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
