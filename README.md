# Linux SuManager

> 在 Linux 桌面上为 `su` / `sudo` 提供类 Android“Root 管理器”的 **允许 / 拒绝** 确认弹窗

![Linux SuManager 确认弹窗](docs/dialog.png)

**Linux SuManager** 通过 PAM（`pam_exec.so`）接入系统的提权认证流程。当终端或应用请求切换到 root 时，它会在当前桌面弹出一个置顶确认窗口，显示 **发起应用、进程链、请求方式和精确命令**，由用户选择 **拒绝** 或 **允许**。

它不保存密码：点击“允许”会直接跳过密码认证完成本次提权；点击“拒绝”、按 `Esc`、关闭窗口或等待超时则认证失败。检测不到图形会话或弹窗程序故障时，会自动回退到系统原有的密码认证，避免把系统锁死。

> **项目状态：早期可用原型（early-stage prototype）**
>
> - 已在 Ubuntu 26.04 + LXQt + X11 + util-linux `su` + `sudo-rs` 环境实测通过：真实 `su` 弹窗允许、真实 `sudo` 弹窗拒绝与允许、重启后自动恢复。
> - 30 项自动化测试通过，覆盖真实 `libpam` 控制流、PAM 助手、PyQt6 界面和安装/卸载逻辑。
> - **Linux SuManager 不是经过安全审计的强安全边界，也不能抵御本机恶意软件**；它与 Android Magisk / KernelSU 的隔离模型完全不同。使用前请务必阅读 [风险、安全边界与已知局限](#风险安全边界与已知局限)。

---

## 目录

- [特性](#特性)
- [与现有方案对比](#与现有方案对比)
- [适用环境与依赖](#适用环境与依赖)
- [安装](#安装)
- [使用说明](#使用说明)
- [配置](#配置)
- [工作原理](#工作原理)
- [风险、安全边界与已知局限](#风险安全边界与已知局限)
- [恢复与防锁死](#恢复与防锁死)
- [故障排查](#故障排查)
- [开发与测试](#开发与测试)
- [项目结构](#项目结构)
- [贡献](#贡献)
- [许可证](#许可证)

---

## 特性

- **提权确认弹窗**：覆盖 `su`、`su -` / `su -l`、`sudo`、`sudo -i` 向 root 的提权请求。
- **信息透明**：弹窗显示发起应用、进程调用链、请求方式（如 `su → root`）和请求命令（最多显示 400 字符）。
- **安全默认值**：初始焦点在“拒绝”；`Esc`、关闭窗口均按拒绝处理且不记住；默认 30 秒无操作自动拒绝。
- **可选的“记住此选择”**：对同一应用、同一精确命令在设定时间内（默认 300 秒，最长 900 秒）不再重复询问；允许和拒绝均可记住；重启后清空。超时、`Esc`、关闭窗口不会记住。
- **故障安全回退**：无图形会话、弹窗程序缺失/崩溃/输出异常时，自动回到原始密码认证；不会因弹窗损坏而放行或锁死。
- **权限分离**：PAM 助手以有效 UID 0、真实 UID = 发起用户的凭据运行；图形界面降权为发起用户运行，使用白名单环境变量；状态与授权仅 root 可读写。
- **可信显示来源**：root 助手通过 `systemd-logind` 解析用户的本地活动图形会话，不信任请求进程自己传入的 `DISPLAY`。
- **无守护进程、无网络访问、无需编译**：安装/卸载均为一个安装脚本，运行时只依赖 Python 3、PyQt6 和系统 PAM/logind。

---

## 与现有方案对比

| 方案 | 机制 | 与 Linux SuManager 的区别 |
| --- | --- | --- |
| Android Magisk / KernelSU / APatch | 内核/守护进程拦截 `su`，结合应用 UID、签名和策略授予 root | Android 专属，无法用于 Linux 桌面；Linux SuManager 没有签名校验、按应用策略或命名空间隔离 |
| [Sentinel](https://github.com/atayoez/sentinel) | PAM 模块 + polkit agent + 确认弹窗，支持 Allow/Deny/超时/记住，对 `sudo-rs` 友好 | 思路最接近，但仅支持 Wayland，前端面向 KDE Plasma / COSMIC；Linux SuManager 面向 X11/LXQt（Wayland 路径仅有基本实现且未验证） |
| [hypr-uac](https://github.com/hex110/hypr-uac) | PAM + `pam_exec` 确认弹窗 | 面向 Hyprland（Wayland） |
| Polkit + `lxqt-policykit-agent` 等 polkit agent | 应用通过 `pkexec` / polkit 请求权限时由 agent 弹窗 | 弹出的是密码框而非“允许/拒绝”；只覆盖走 polkit 的应用，不拦截终端 `su` / `sudo` |
| `lxqt-sudo`、`gksudo` 等图形前端 | 程序主动调用时以图形方式询问密码 | 需要应用主动调用；不会拦截普通 `su` / `sudo` |
| `SUDO_ASKPASS` / `lxqt-openssh-askpass` 等 askpass | 把密码提示显示为图形窗口 | 只是图形化密码输入，不提供允许/拒绝和策略 |
| 自行用 `pam_exec` + `zenity` 拼脚本 | 在 PAM 栈中执行图形确认 | 需要自行处理状态传递、超时、并发、无桌面回退和防伪造；Linux SuManager 是一个完整实现 |

Linux SuManager 与上述项目没有关联，也未复用其代码。

---

## 适用环境与依赖

### 已验证环境

Linux SuManager 在以下环境开发并实测：

- **系统**：Ubuntu 26.04（x86_64），Debian 风格 PAM 配置
- **桌面**：LXQt，X11 会话（由 systemd-logind 管理）
- **提权程序**：util-linux `su` 2.41.3（setuid root）、`sudo-rs` 0.2.13（setuid root）
- **运行时**：`systemd-logind` / `loginctl`、Python 3.14.4（`/usr/bin/python3`）、PyQt6 6.10.2
- **实测内容**：`su` 弹窗允许提权；`sudo` 弹窗拒绝与允许；重启后 `/run/sumanager` 自动重建；30 项自动化测试

### 预期可用但未验证

- 其他 Debian / Ubuntu 衍生发行版（相同 PAM 配置布局）
- 其他 X11 桌面（XFCE、LXDE、KDE X11 等），前提是会话由 logind 管理且 Xauthority 位于标准位置
- 经典 `sudo`（非 sudo-rs）：代码逻辑应兼容，但未实测
- Wayland：代码中有基本支持（见[工作原理](#工作原理)），**未经实测**；部分合成器可能忽略“置顶”提示或不允许激活窗口

### 不适用或未支持

- 非 Linux 系统（Android、macOS、BSD、Windows）
- **没有 systemd-logind 的系统**：root 助手无法可信地定位图形会话，会始终回退到密码认证
- **PAM 布局中没有 `@include common-auth` 的系统**（如部分非 Debian 系发行版）：安装器会报错并保持 PAM 不变
- 无本地图形会话的纯 SSH / 服务器系统：没有弹窗，直接回退密码认证
- 未拦截：`pkexec` / polkit、`doas`、`run0`、切换到非 root 用户的 `su`、登录 / 修改密码、`NOPASSWD` 规则的 sudo、root 自身的操作，以及任何不经过 PAM 的提权路径

### 系统前提

1. `/etc/pam.d/su`（以及可选的存在时 `/etc/pam.d/sudo`、`/etc/pam.d/sudo-i`）存在且含有 `@include common-auth`。缺失的 `sudo` / `sudo-i` 会被跳过；使用 `--su-only` 时只需要 `su`。
2. `su` / `sudo` 必须为 setuid root，调用 PAM 时有效 UID 为 0、真实 UID 为发起用户。
3. 若 `/etc/pam.d/su-l` 存在，它应通过 `include su` 复用 `su` 的 auth 栈（Debian / Ubuntu 默认如此），这样 `su -` / `su -l` 会自动被覆盖。若你的系统为 `su -l` 使用独立配置，需要自行接入。
4. 图形会话由 logind 管理，且对 `loginctl show-user <uid>` 可见；会话类型为 `x11` 或 `wayland`、`Class=user`、`Remote=no`、`State=active`。
5. X11 下 Xauthority 必须是当前用户所有、且组/其他不可写的常规文件，位于以下位置之一：
   - `/run/user/<uid>/.Xauthority`
   - 会话 leader 环境变量 `XAUTHORITY` 指向的位置
   - `$HOME/.Xauthority`
6. X11 的 `DISPLAY` 必须是本地显示（`:0`、`:1.0` 等）；远程 X 转发地址不被信任。
7. 为正确显示中文界面，建议安装 CJK 字体（如 Noto Sans CJK SC）；否则中文可能显示为方框。

### 依赖程序

| 依赖 | 必需性 | 用途 / 说明 |
| --- | --- | --- |
| Linux + PAM + `pam_exec.so` | 必需 | PAM 栈通过 `pam_exec.so` 调用 Linux SuManager 助手；Debian/Ubuntu 通常在 `libpam-modules` 包中 |
| `/usr/bin/python3`（≥ 3.9） | 必需 | 助手 shebang 固定为 `/usr/bin/python3 -I`，必须是系统 Python；已在 3.14 测试 |
| PyQt6（Qt 6，含 XCB 平台插件） | 弹窗必需 | 必须能被 `/usr/bin/python3` 导入，而不是只在某个虚拟环境/conda 中可用；缺失或 Qt 插件异常时助手会回退密码认证（不锁死，但没有弹窗）。Debian/Ubuntu 包名通常为 `python3-pyqt6`，Qt 平台插件可能需 `libxcb-cursor0` 等 |
| `systemd` / `systemd-logind`（`loginctl`） | 生产环境必需 | root 助手解析可信图形会话；缺失时回退密码认证 |
| setuid root 的 `su` / `sudo` | 必需 | 被拦截的提权程序 |
| X11 会话 + 可读 Xauthority（或 Wayland 合成器） | 弹窗必需 | 图形界面显示目标 |
| CJK 字体（Noto Sans CJK SC、Droid Sans Fallback 等） | 推荐 | 显示中文界面；缺失时可能出现方框 |
| `libpam.so.0` | 安装器自检 | 安装时用 ctypes 调用 `pam_start_confdir()` 验证修改后的 PAM 配置；缺失则跳过自检（不建议） |
| `systemd-tmpfiles` | 可选 | 开机创建 `/run/sumanager`；助手自身也会按需创建 |
| `pkexec` + 正在运行的 polkit agent | 可选 | 用 `pkexec "$PWD/install.sh"` 以图形密码框方式安装 |
| `bash` | 安装脚本 | `install.sh` 是 bash 脚本 |

> Linux SuManager 不依赖编译器、网络连接或额外的 Python 第三方包（除 PyQt6 外只用标准库）。

---

## 安装

### 安装前必读

- Linux SuManager 的“允许”**不会要求输入 root 密码**。任何能操作你解锁后桌面会话的人或程序，都可能点击“允许”获得 root 权限。请先阅读[风险章节](#风险安全边界与已知局限)确认你接受这一权衡。
- **安装或测试时，请先保持一个已登录的 root 终端**（例如提前执行 `sudo -i`），直到你验证新开终端能正常弹窗与提权。同时请确保自己知道 root 密码，并可以从 TTY（`Ctrl+Alt+F2`）或 LiveCD 恢复。
- 安装会修改 `/etc/pam.d/su`、`/etc/pam.d/sudo`、`/etc/pam.d/sudo-i`（`--su-only` 只修改 `su`）。安装器会自动备份、用 `libpam` 验证新配置，并在失败时回滚。

### 快速开始

```bash
# 获取源码（将 <仓库地址> 替换为实际地址）
git clone <仓库地址> linux-su-manager
cd linux-su-manager

# 1. 预览界面（不需要 root，不修改系统；默认 30 秒后自动关闭）
python3 src/sumanager_ui.py --demo
python3 src/sumanager_ui.py --demo --timeout 5

# 2. 安装：接入 su / su -l / sudo / sudo -i
sudo ./install.sh

# 或者只接入 su / su -l，完全不改动 sudo 的 PAM 配置
sudo ./install.sh --su-only

# 在桌面环境下也可以用图形密码框安装
pkexec "$PWD/install.sh"
```

### 安装器做了什么

1. 将程序安装到 `/usr/local/lib/sumanager/`（root:root，目录和文件仅 root 可写）：

   | 文件 | 权限 | 作用 |
   | --- | --- | --- |
   | `sumanager-pam` | 0755 | PAM 助手（`gate-prompt` / `gate-denied`） |
   | `sumanager-ui` | 0755 | PyQt6 确认弹窗 |
   | `sumanager_common.py` | 0644 | 配置、进程分析、授权存储 |

2. 若 `/etc/sumanager/sumanager.conf` 不存在则写入默认配置（0644）；已存在则保留，升级不会覆盖用户配置。
3. 写入 `/etc/tmpfiles.d/sumanager.conf`（`d /run/sumanager 0700 root root -`），并立即创建 `/run/sumanager`（`0700 root:root`）。
4. 将 **去掉 Linux SuManager 接入块之后** 的原始 PAM 内容备份到 `/etc/sumanager/pam-backup-YYYYmmdd-HHMMSS/`（`0700`，含 `README.txt` 恢复说明）。只备份本次实际修改的文件；升级或重装也不会把旧 Linux SuManager 块存入备份。
5. 在目标 PAM 文件的 `@include common-auth` 之前插入如下带标记的配置块：

   ```pam
   # BEGIN sumanager (managed by sumanager installer)
   auth [success=done default=ignore] pam_exec.so quiet /usr/local/lib/sumanager/sumanager-pam gate-prompt
   auth [success=die default=ignore] pam_exec.so quiet /usr/local/lib/sumanager/sumanager-pam gate-denied
   # END sumanager (managed by sumanager installer)
   ```

6. 把修改后的 `/etc/pam.d` 复制到临时目录，用真实 `libpam` 的 `pam_start_confdir()` 验证所有目标入口能够加载；若失败，自动回滚已写入的 PAM 文件并报错退出。
7. 安装是幂等的：重复运行不会重复插入配置块；如果所有目标均已是最新则不会产生新备份。缺失的 `/etc/pam.d/sudo` 或 `/etc/pam.d/sudo-i` 会被跳过并提示；所有目标都不存在时安装器报错退出。

> **为什么 `pam_exec.so` 不加 `seteuid`？**
> `pam_exec.so` 的 `seteuid` 选项会调用 `setuid(geteuid())`，把助手的 **真实 UID 也变成 0**，助手就无法分辨是谁在请求。不加时助手继承 `su` / `sudo` 的凭据：**真实 UID 是发起用户，有效 UID 为 0**（因为 `su` / `sudo` 是 setuid root）。请勿手动添加 `seteuid`。

### 第一次验证

保持一个已打开的 root 终端，另开一个终端：

```bash
su -c id
```

预期行为：

| 操作 | 结果 |
| --- | --- |
| 弹出窗口，点击 **允许** | `su` 不再要求密码，直接输出 `uid=0(root) gid=0(root) groups=0(root)` |
| 点击 **拒绝**、按 `Esc`、关闭窗口或等待 30 秒 | 输出 `su: Authentication failure`（或类似信息），命令不执行 |
| 勾选“记住此选择”后点击允许/拒绝 | 5 分钟内同一应用发起的同一条精确命令不再弹窗（勾选拒绝则直接拒绝） |
| 执行 `sudo id` | 同样弹窗（受 sudo 时间戳缓存影响，见[关于 sudo 的注意点](#关于-sudo-的注意点)） |
| 执行 `su - alice`（切到普通用户） | 不弹窗，仍走系统原来的密码认证 |
| 在 root 终端中执行 `su` | 由 `pam_rootok.so` 直接放行，不弹窗 |

Linux SuManager 的操作日志使用 syslog tag `sumanager`，可以这样查看：

```bash
journalctl -t sumanager -n 20
```

日志会记录决定（`ALLOW` / `DENY`）、用户、PAM 服务、目标用户、发起应用名、是否记住，以及最多 300 字符的命令。不要将密码、令牌等敏感信息作为命令行参数传入。

### 状态、升级与卸载

```bash
sudo ./install.sh --status      # 查看 PAM 接入状态、当前配置和活动授权
sudo ./install.sh              # 重装 / 更新已安装的助手程序和 PAM 接入
sudo ./install.sh --uninstall  # 移除 PAM 接入块、删除已安装程序文件和 /run/sumanager
```

- `--status` 显示每个服务的 PAM 接入状态、程序文件是否存在、当前配置以及 `/run/sumanager/grants.json` 中的活动授权（查看授权通常需要 root，因为 `/run/sumanager` 是 `0700`）。
- `--uninstall` 在删除接入块前会把当前 PAM 文件副本保存到 `/etc/sumanager/pam-cleanup-<时间>/`，并删除 `/usr/local/lib/sumanager/`、`/etc/tmpfiles.d/sumanager.conf` 和 `/run/sumanager`。`/etc/sumanager/` 下的配置和备份会保留；如不再需要可手动删除：

  ```bash
  sudo rm -rf /etc/sumanager
  ```

- 系统更新（如 `util-linux`、`sudo` 包升级）可能覆盖 `/etc/pam.d/su` 等文件。如果更新后发现弹窗失效，重新运行 `sudo ./install.sh` 即可恢复接入。

---

## 使用说明

### 弹窗交互

| 用户操作 | 传回助手的决定 | 是否记住 | 认证结果 |
| --- | --- | --- | --- |
| 点击“允许” | `allow` | 未勾选 = 否；勾选 = 是 | 通过，跳过后续密码认证 |
| 点击“拒绝” | `deny` | 未勾选 = 否；勾选 = 是 | 失败，不执行命令 |
| 按 `Esc` 或关闭窗口 | `deny` | 永不记住 | 失败 |
| 倒计时超时 | `timeout` | 永不记住（忽略复选框） | 失败 |

- 初始键盘焦点在 **拒绝**，直接按 `Enter` 也是拒绝；按 `Tab` 可在“记住”复选框、“拒绝”、“允许”之间切换。界面上的“拒绝”是白底默认按钮，“允许”是蓝色按钮。
- 复选框默认不勾选；当 `remember_seconds = 0` 时复选框隐藏且不会记录任何授权。
- 窗口会尝试置顶并激活，但部分窗口管理器/合成器可能忽略置顶或激活请求。
- 同一时刻的多个提权请求会各自弹出独立窗口，没有队列。

### 什么会触发、什么不会触发

| 场景 | 是否触发 Linux SuManager |
| --- | --- |
| `su`、`su -`、`su -l` 切换到 root（`su-l` 复用 `su` 配置） | 是；注意 `su -`/`su -l` 的 PAM 服务名是 `su-l`，需同时保留 `enabled_services` 中的 `su` 与 `su-l` |
| `sudo`、`sudo -i`（在 sudo 需要重新认证时） | 是（PAM 服务 `sudo` / `sudo-i`） |
| `sudo` 命中时间戳缓存，或规则为 `NOPASSWD` | 否，sudo 根本不调用 PAM 认证 |
| `su` 切换到非 root 普通用户 | 否，走原密码认证 |
| root 自己执行 `su` / `sudo` | 否（`su` 由 `pam_rootok.so` 直接放行；助手也会忽略 root 调用者） |
| `pkexec` / polkit 应用 | 否，仍由 polkit agent 处理 |
| `doas`、`run0`、直接执行其他 setuid 程序 | 否 |
| 登录、锁屏解锁、修改密码、SSH 登录 | 否（只修改了 `su` / `sudo` / `sudo-i` 的 auth 栈） |
| 无本地图形会话（纯 SSH、TTY） | 不弹窗，回退密码认证 |
| 弹窗程序不可用 / 崩溃 | 不弹窗，回退密码认证 |

### 关于“记住此选择”

- 仅对 **同一登录会话 × 同一服务组（su 或 sudo）× 同一目标用户 × 同一发起应用（可执行文件 + argv）× 同一精确提权命令 argv** 生效；键值经 SHA-256 哈希后保存在 `/run/sumanager/grants.json`。
- 默认 300 秒，可配置为 0–900 秒。授权保存在内存文件系统（`/run`）中，**重启即失效**；到期自动失效。注销不会立即清空，最长保留至设定时长结束。
- 超时、`Esc`、关闭窗口不会记住；超时即使勾选复选框也会被忽略。
- 允许的“记住”会跳过密码；拒绝的“记住”会在有效期内直接拒绝相同请求，不再弹窗。
- 特别是对 `su`（无参数）或 `sudo -i` 这类交互式 root shell 勾选“记住”，相当于允许该应用在有效期内再次启动 root shell。请谨慎勾选。取消勾选时每次请求都会询问。

### 关于 `sudo` 的注意点

- **时间戳缓存**：`sudo` 默认在成功认证后缓存凭证若干分钟（常见为 15 分钟，具体取决于发行版和配置），期间再次 `sudo` 不会重新调用 PAM，因此也不会弹出 Linux SuManager。如果希望每次都弹窗，可在 sudoers 中设置 `Defaults timestamp_timeout=0`（修改后可用 `sudo -k` 清除当前缓存；修改 sudoers 前务必用 `visudo` 校验语法）。
- **`NOPASSWD` 规则**：sudoers 中的 `NOPASSWD` 命令不经过 PAM 认证，Linux SuManager 无法拦截。
- 如果只需要拦截 `su`，建议使用 `sudo ./install.sh --su-only`，避免 sudo 缓存导致的困惑。

### 日志

- syslog tag：`sumanager`（facility `LOG_AUTHPRIV`）。
- 记录内容包括决定、类型（手动/记住/超时）、用户名、PAM 服务、目标用户、发起应用名、`remember` 标志和命令（最多 300 字符）。
- 示例：

  ```text
  sumanager[1234]: ALLOW user=alice service=su target=root app=lxterminal remember=False cmd='su -c id'
  sumanager[1235]: DENY (remembered grant) user=alice service=su target=root app=lxterminal cmd='su -c id'
  ```

- 查看：`journalctl -t sumanager -n 20`。
- 在拒绝或回退密码时，PAM 自身还可能记录 `pam_exec(su:auth): /usr/local/lib/sumanager/sumanager-pam failed: exit code 1`。这是正常的非零退出控制流（由 `default=ignore` / `success=die` 控制），不代表安装损坏；具体原因看 `sumanager` 标签的日志。

---

## 配置

配置文件位于 `/etc/sumanager/sumanager.conf`，修改后对下一次提权请求立即生效，无需重启任何服务：

```ini
[general]
# 弹窗多少秒后自动拒绝（0 = 不自动拒绝；会被限制在 0..600 之间）
timeout = 30

# “记住此选择”的时长，单位秒（0 = 隐藏复选框且不记录授权；最大 900）
remember_seconds = 300

# 哪些 PAM 服务会触发 Linux SuManager（逗号分隔，大小写不敏感）
enabled_services = su, su-l, sudo, sudo-i
```

| 配置项 | 默认值 | 允许范围 | 说明 |
| --- | --- | --- | --- |
| `timeout` | `30` | 0–600（超出范围会被截断） | 弹窗倒计时秒数；`0` 表示弹窗不自动拒绝，但界面进程若持续 300 秒无响应，助手会强杀并回退密码认证 |
| `remember_seconds` | `300` | 0–900（超出范围会被截断） | “记住此选择”有效时长；为 `0` 时隐藏复选框，也不读取/写入授权 |
| `enabled_services` | `su, su-l, sudo, sudo-i` | 逗号分隔的服务名 | 助手只对这些 PAM 服务弹窗；移除某服务后该服务回退密码认证（PAM 接入块仍保留） |

- 配置文件缺失、无法读取、格式错误或值无效时，会按代码内默认值回退：`timeout=30`、`remember_seconds=300`、启用全部四个服务。
- `enabled_services` 设为空值表示所有服务都不触发弹窗（全部回退密码）。
- `su -` / `su -l` 的 PAM 服务名是 `su-l`，如果希望覆盖登录式 `su`，请同时保留 `su` 和 `su-l`。
- 如需查看当前生效的配置和活跃授权：`sudo ./install.sh --status`。
- 如需清空已记住的授权：`sudo rm -f /run/sumanager/grants.json`（下一次请求会重新创建）。
- `enabled_services` 只控制助手是否介入；要从 PAM 层彻底移除某个服务的接入，请重新运行 `--su-only` 或编辑 PAM 文件/卸载。

---

## 工作原理

### 整体流程

```text
用户应用（终端 / 程序）
   │ 调用 su / sudo
   ▼
su / sudo（setuid root：真实 UID=用户，有效 UID=0）
   │ PAM auth 栈，在 @include common-auth 之前：
   ├─ pam_exec → sumanager-pam gate-prompt
   │      ├─ 解析请求（读取 /proc 的进程链、argv、可执行文件）
   │      ├─ 查询 /run/sumanager/grants.json 中是否有记住的授权
   │      ├─ 通过 logind 解析可信图形会话
   │      └─ 降权到普通用户运行 sumanager-ui（白名单环境 + 私有管道）
   │              └─ 弹窗 → stdout 返回 JSON：{"decision": "...", "remember": bool}
   └─ pam_exec → sumanager-pam gate-denied（仅当 gate-prompt 失败时由 PAM 继续执行）
```

### PAM 控制流

安装后的 PAM 片段（位于 `@include common-auth` 之前）：

```pam
# BEGIN sumanager (managed by sumanager installer)
auth [success=done default=ignore] pam_exec.so quiet /usr/local/lib/sumanager/sumanager-pam gate-prompt
auth [success=die default=ignore] pam_exec.so quiet /usr/local/lib/sumanager/sumanager-pam gate-denied
# END sumanager (managed by sumanager installer)
```

| 结果 | `gate-prompt` 退出码 | `gate-denied` 退出码 | PAM 行为 |
| --- | --- | --- | --- |
| 允许（手动或记住） | 0，写入 `allow` 状态 | 不执行（`success=done` 已结束） | 认证成功，跳过后续 `common-auth` |
| 拒绝 / 超时（手动或记住） | 1，写入 `deny` 状态（被忽略） | 0（`success=die`） | 认证立即失败，**不回退到密码** |
| 用户取消 / UI 故障 / 无桌面 / 不适用（如非 root 目标） | 1，不写状态（被忽略） | 1，被忽略 | 继续 `common-auth`，按原方式密码认证 |

- `gate-prompt` 非零退出还会触发 `pam_exec` 的 PAM 日志，看起来像报错，实际是预期控制流的一部分。
- `deny` 状态按调用进程（`su`/`sudo` 进程的 PID 与启动时间）记录；拒绝后 `gate-denied` 会把状态锁存为 `deny-latched`，因此 sudo 的多次重试不会反复弹出窗口，而是直接失败。
- `allow` 状态在 `gate-denied` 中被消费；旧的状态文件超过 1 小时后会被清理。

### 请求解析与“记住”键

- 助手读取 `/proc/<ppid>/...` 获取调用它的 `su` / `sudo` 进程的 argv、可执行文件、会话 ID（audit `sessionid`）和 `loginuid`，再沿父进程链最多追踪 6 层。
- “发起应用”取父进程链中第一个不属于包装器的进程（跳过 `sh` / `bash` / `dash` / `zsh` / `env` / `su` / `sudo` / `pkexec` / `setsid` / `nohup` / `xargs` 等）；找不到时退回为提权进程自身。进程链最多显示 4 个祖先进程加上提权进程本身。
- 只拦截 `su` / `su-l` 切换到 uid 0 的请求，以及 `sudo` / `sudo-i` 请求；`su` 到普通用户、未知目标、非启用服务、root 调用者都会直接回退。
- “记住”的键是以下字段拼接后的 SHA-256：

  ```text
  UID + audit session id + loginuid + 服务组(su|sudo) + 目标用户 + 发起应用(exe 或 comm + argv) + 提权命令的完整 argv
  ```

- 授权保存在 `/run/sumanager/grants.json`（`0600 root:root`，`/run/sumanager` 为 `0700`），使用文件锁和临时文件原子替换写入；普通用户无法读取或伪造。
- 记住的授权在到期或重启后失效；手动删除 `grants.json` 也会立即清空。

### 权限分离与显示来源校验

- **凭据**：`pam_exec.so` 不加 `seteuid`，助手保持真实 UID = 发起用户、有效 UID = 0，因此既能读写 root 专属的 `/run/sumanager`，又能知道是谁发起的请求。
- **图形界面降权**：助手用 `setuid/setgid` 把子进程切换到发起用户及其主组，清空附加组，`start_new_session=True`，`cwd="/"`，`umask=077`，只传递白名单环境变量（`HOME`、`USER`、`LOGNAME`、`SHELL`、`PATH`、`XDG_RUNTIME_DIR`、`DBUS_SESSION_BUS_ADDRESS`、locale、`DISPLAY`/`XAUTHORITY` 或 Wayland 变量），不会泄露 `PAM_*`、`SUMANAGER_*` 或其他环境变量。
- **可信显示发现（仅生产模式 euid=0）**：
  1. 调用 `loginctl show-user <uid>` 和 `loginctl show-session <sid>`，筛选出该用户的本地、活动、`Class=user` 的 `x11`/`wayland` 会话，并按 active、x11、有 Display 的优先级评分选择一个。
  2. X11：`DISPLAY` 取自 logind 的 `Display`（或会话 leader 进程环境），且必须匹配 `^:[0-9]+(\.[0-9]+)?$`；`XAUTHORITY` 依次尝试 `/run/user/<uid>/.Xauthority`、会话环境中的 `XAUTHORITY`、`$HOME/.Xauthority`，要求是当前用户所有且组/其他不可写的普通文件。
  3. Wayland：要求 `WAYLAND_DISPLAY` 来自会话 leader 环境，且是 `XDG_RUNTIME_DIR` 下属于当前用户的 socket。**此路径未实测**。
  4. 绝不使用请求进程自带的 `DISPLAY` / `XAUTHORITY`（但同一登录会话的其他用户进程环境会在会话 leader 环境不可读时，作为 `XAUTHORITY`/locale 的后备来源；`DISPLAY` 不会从该后备来源获取）。
- **界面协议**：`sumanager-ui` 从 stdin 读取一行 JSON 请求，向 stdout 输出一行 JSON 决定（`{"decision":"allow|deny|timeout","remember":true|false}`）。界面以普通用户运行；助手通过私有管道读取结果，超时（`timeout + 15` 秒，`timeout=0` 时为 300 秒）会杀死界面进程组并按故障处理（回退密码）。界面非零退出、输出非 JSON、无输出或决定值异常都按故障处理，而非放行或拒绝。
- **界面防注入**：所有动态文本使用 Qt `PlainText` 渲染，清理控制字符；命令截断为 400 字符，应用名 80 字符；长命令自动换行，避免 HTML/转义序列干扰界面。
- **开发 / 测试模式（euid≠0）**：仅在非 root 运行（测试）时使用当前环境中的 `DISPLAY`/`WAYLAND_DISPLAY`，并允许 `SUMANAGER_STATE_DIR`、`SUMANAGER_CONFIG` 环境变量覆盖状态目录与配置路径；生产模式（euid=0）完全忽略这些覆盖。

---

## 风险、安全边界与已知局限

> **请认真阅读本节。** Linux SuManager 的目标是 **知情同意、防误操作和可见性**，类似 Android Root 管理器的交互体验，但 **不是** 与 Android 同等级的安全隔离机制。不要把它当作抵御本机恶意软件或替代密码认证的强安全边界。

### 1. 点击“允许”不需要密码

这是产品设计的核心特性，也是最重要的安全权衡：

- 任何能够操作你当前桌面会话的人（包括离开座位时路过的人）或任何能以你的身份在 X11 会话中模拟点击的程序，都可以点击“允许”，从而在不知道 root 密码的情况下获得 root 权限。
- Linux SuManager 不会再次验证密码、生物识别或硬件密钥。
- **缓解措施**：离开时锁屏；不要在不可信环境或多人共用的解锁会话中使用；将 `remember_seconds` 设为 0；缩小 `timeout`；只用 `--su-only`；对高安全要求场景保留传统密码认证（不要安装 Linux SuManager）。

### 2. X11 没有可信输入和可信界面

- 同一用户下的程序可以伪造外观相同的窗口、截屏、记录键盘，或使用 XTEST 向当前焦点窗口注入按键/鼠标事件来点击“允许”。
- 由于界面进程以你的 UID 运行，在未启用 Yama ptrace 限制或限制较宽松的系统上，同一 UID 的恶意程序还可能通过调试/注入界面进程来篡改其输出或行为，或直接干扰你的桌面会话。
- 助手虽然做了权限隔离、可信 `DISPLAY` 解析和 root 专属状态目录，但底层 X11 不提供客户端隔离与可信输入路径，单个应用无法消除这一限制。
- **更可信的环境**：Wayland（通常禁止跨客户端注入输入，但界面伪造和用户误点仍可能发生）、独立的管理员账户、TTY 密码认证，或硬件认证。Linux SuManager 的 Wayland 路径未经实测。
- **Linux SuManager 能防的**：正常应用、脚本、后台进程在你不知情时悄悄提权；误操作；提供谁在请求、请求什么的可见性。
- **Linux SuManager 不能防的**：已经以你的 UID 运行的恶意软件、被入侵的桌面会话、能通过其他路径获得 root 的攻击者。

### 3. 应用身份只是展示信息，不是加密认证

- 与 Android 通过应用 UID、签名校验调用者不同，Linux SuManager 的“发起应用”来自 `/proc` 中的 `comm`、`exe` 和 `argv`，都可以被复制二进制、修改进程名或参数来模仿。
- “记住”的键包含这些信息，但它们用于区分正常请求，不是安全凭据；同一用户会话中，任何知道精确命令和发起应用 argv 的程序都可以复用已记住的授权（前提是能在同一会话中触发同一个 PAM 请求）。
- 进程链和命令是认证时刻的快照；界面最多显示 400 字符的命令，日志记录最多 300 字符。不要依赖截断后的界面来审查超长命令，也不要假定界面显示的就是完整环境或完整脚本内容。

### 4. “记住此选择”扩大授权窗口

- 勾选并允许后，同一应用可在最长 900 秒（默认 300 秒）内多次以相同精确命令提权而不再询问；对交互式 root shell（`su`、`sudo -i`）勾选记住相当于临时授予该应用启动 root shell 的能力。
- 勾选并拒绝会记住拒绝，但同样会在有效期内阻止用户重新考虑（除非到期、重启或删除 `grants.json`）。
- 记住的授权保存在 `/run`（tmpfs），重启即失效；但注销后到过期前仍然有效，且同一会话内其他进程也可能触发匹配请求。
- 高安全场景请将 `remember_seconds = 0`，并保持复选框未勾选。

### 5. 覆盖范围有限，存在多种绕过

- **sudo 时间戳缓存**：缓存期内再次 `sudo` 不会触发 PAM 认证，也不会弹窗。
- **`NOPASSWD` 规则**：不经过 PAM 认证，Linux SuManager 看不到。
- **pkexec / polkit**：仍由 polkit agent 弹密码框，Linux SuManager 不拦截。
- **其他提权方式**：`doas`、`run0`、其他 setuid 程序、systemd 服务、cron、容器/虚拟机、已有 root 进程等均不在范围内。
- **非 root 目标**：`su` 切换到普通用户不弹窗；root 调用者不弹窗。
- **其他 PAM 服务**：只修改并处理 `su` / `su-l` / `sudo` / `sudo-i`；登录、解锁、`passwd`、SSH 等不会弹窗。
- **恶意修改**：能修改 `/etc/pam.d`、`sudoers` 或 `/usr/local/lib/sumanager` 的人已经拥有 root，Linux SuManager 无法阻止他们。
- **SSH 远程请求**：如果发起用户同时有本地活动图形会话，远程触发的 `su` / `sudo` 会在本地桌面弹窗；如果没有本地图形会话，则回退到密码认证。用户不应允许来历不明的弹窗。

### 6. 显示发现依赖 systemd-logind 和桌面环境

- root 助手只信任 logind 报告的本地活动图形会话。没有 logind、会话类型不是 `x11`/`wayland`、会话不是 active、远程会话，或无法解析 Xauthority 时，不会弹窗，而是回退到密码认证。
- 多个同时活动的图形会话时，只选择一个评分最高的会话，不能保证弹窗出现在你正在看的显示器上。
- 会话在非标准位置保存 Xauthority（且不在上述三个候选路径中）时，界面可能因缺少 X 授权而启动失败，最终回退密码认证。
- `sumanager-ui` 依赖 PyQt6 及 Qt 的 `xcb` 平台插件；缺失依赖或缺少系统库（如部分发行版上的 `libxcb-cursor0`）时，弹窗无法显示并回退密码认证。可用 `sumanager-ui --demo` 在桌面终端中诊断。
- Wayland 路径仅实现基本逻辑且未经验证；某些合成器可能不支持置顶或激活窗口。

### 7. PAM 配置与维护风险

- Linux SuManager 会修改关键系统文件 `/etc/pam.d/su`、`/etc/pam.d/sudo`、`/etc/pam.d/sudo-i`。虽然安装器有备份、`libpam` 加载自检和自动回滚，但没有在真实登录/重启流程中做完整验证；错误的配置可能影响 `su` / `sudo` 的使用。
- 安装或测试前请保留一个 root 会话，并确保可以通过 TTY 或 LiveCD 恢复（见[恢复与防锁死](#恢复与防锁死)）。
- 系统包升级可能覆盖 PAM 配置，导致 Linux SuManager 接入丢失（回退到密码认证，不会阻止提权）。升级后需要重新运行 `./install.sh`。
- 不要给 `pam_exec.so` 添加 `seteuid` 选项；不要把 `/usr/local/lib/sumanager` 或 `/etc/sumanager` 的权限改成普通用户可写；不要把 `SUMANAGER_STATE_DIR` 当作生产配置（生产模式忽略）。
- 依赖 `/run/sumanager` 为 root 所有且 `0700`；若该目录被其他方式破坏为错误属主，助手会报内部错误并回退密码认证。

### 8. 日志与隐私

- 为便于审计，syslog 会记录最多 300 字符的命令行。如果命令行中包含密码、令牌、内嵌凭据，它们可能进入系统日志（且 `adm` / `systemd-journal` 组成员可读）。请不要通过这些方式传敏感参数。
- Linux SuManager 不收集遥测、不联网、不读取与认证无关的用户文件。

### 9. 尚未完成 / 实验性内容

- 未在 Ubuntu/Debian 之外、经典 `sudo`、Wayland 或非 LXQt 桌面上验证。
- 界面文案目前为简体中文，未做多语言本地化；界面宽度固定 600px，长内容依赖自动换行。
- 没有应用签名、应用级策略、包名识别、领导权隔离或图形化管理界面。
- 没有包装/自动化的重启后回归测试；只在单机环境实测过。

---

## 恢复与防锁死

1. **安装前**保留一个已登录的 root 终端（如 `sudo -i`），并且确认你知道 root 密码、可以切到 TTY（`Ctrl+Alt+F2`）或使用 LiveCD。
2. 安装器会自动备份。手动恢复时请选择对应的备份目录（`/etc/sumanager/pam-backup-<时间>/`）：

   ```bash
   sudo cp /etc/sumanager/pam-backup-<时间>/su     /etc/pam.d/su
   sudo cp /etc/sumanager/pam-backup-<时间>/sudo   /etc/pam.d/sudo
   sudo cp /etc/sumanager/pam-backup-<时间>/sudo-i /etc/pam.d/sudo-i
   ```

   如果备份时某个文件不存在（例如系统没有 `/etc/pam.d/sudo-i`），则无需复制对应文件。

3. 如果你还有 root shell，也可以直接卸载：

   ```bash
   sudo ./install.sh --uninstall
   ```

4. 如果 `sudo` 已经无法使用但 `/etc/pam.d/su` 仍可用（或反之），可以通过另一个提权入口恢复；若两者都受影响，从已登录的 root shell、root TTY 登录或 LiveCD `chroot` 后删除 Linux SuManager 块/恢复备份。
5. 无需 root 的判断故障方法：
   - `journalctl -t sumanager -n 50` 查看助手日志（是否有 `falling back to password`、`internal error`、`UI unavailable` 等）。
   - 在桌面终端运行 `/usr/local/lib/sumanager/sumanager-ui --demo` 检查 PyQt6/Qt 是否能正常显示窗口。
   - 检查 `/usr/local/lib/sumanager/` 文件是否存在且为 root 所有、可执行；检查 `/etc/pam.d/su` 中是否仍有 Linux SuManager 接入块（系统升级后可能丢失）。
6. Linux SuManager 的设计尽量“故障时回退密码认证”而不是拒绝所有访问：助手文件缺失/损坏、无图形会话、界面崩溃、状态目录异常都会走 `default=ignore`，最终回到 `common-auth`。但 **不要依赖这一点代替 root 救援会话**。

---

## 故障排查

| 现象 | 可能原因 | 处理 |
| --- | --- | --- |
| 执行 `su` / `sudo` 不弹窗，直接要求输入密码 | 无本地活动图形会话（SSH/TTY）；`sumanager-ui` 启动失败或缺少 PyQt6/Qt xcb 库；服务不在 `enabled_services`；PAM 接入被升级覆盖 | 查看 `journalctl -t sumanager`；在桌面终端运行 `/usr/local/lib/sumanager/sumanager-ui --demo`；`loginctl show-user <uid>` 确认会话；`sudo ./install.sh --status`；重新运行 `sudo ./install.sh` |
| `su -` / `su -l` 不弹窗，但普通 `su` 弹窗 | `enabled_services` 中没有 `su-l`（`su -l` 的 PAM 服务名是 `su-l`） | 在 `/etc/sumanager/sumanager.conf` 中同时保留 `su, su-l` |
| `sudo` 第一次弹窗，后来不弹了 | sudo 时间戳缓存 | `sudo -k` 清除缓存；需要每次都弹窗可设置 `Defaults timestamp_timeout=0`（用 `visudo`） |
| `sudo` 从不弹窗 | sudoers 含 `NOPASSWD`；时间戳缓存；`/etc/pam.d/sudo` 未接入 | 检查 `sudo -l`、sudoers、`sudo ./install.sh --status` |
| 日志里有 `pam_exec(su:auth): /usr/local/lib/sumanager/sumanager-pam failed: exit code 1` | 拒绝/回退时助手的正常非零退出，PAM 打印的模块失败信息 | 以 `journalctl -t sumanager` 中的原因行为准；如伴随 `no reachable desktop session` 见下一行 |
| `sumanager` 日志显示 `no reachable desktop session...` | logind 没有本地活动 x11/wayland 会话，或 loginctl 查询失败 | 确认在图形界面登录、`loginctl show-session` 的 `Type=active`/`Type=x11`；SSH/TTY 下会回退密码，这是预期行为 |
| 日志显示 `UI unavailable (...)` | PyQt6/Qt 插件/字体/显示授权问题，界面非零退出、崩溃或超时无输出 | 在桌面终端直接运行 `/usr/local/lib/sumanager/sumanager-ui --demo` 看 Qt 报错；安装 PyQt6 与 xcb 依赖；确认 `XAUTHORITY` 可读 |
| 弹窗里的中文显示为方框 | 缺少 CJK 字体 | 安装 `fonts-noto-cjk` 等字体；或自行修改 `src/sumanager_ui.py` 中的字体列表并重装 |
| 弹窗没有置顶或跑到别的显示器 | 窗口管理器/合成器忽略了置顶请求；多会话评分选择了其他会话 | 手动切换窗口；检查是否多个活动图形会话 |
| 执行 `sudo ./install.sh` 报“找不到生效的 '@include common-auth' 行” | 发行版 PAM 布局不是 Debian 风格 | 不要强行安装；需要针对你的发行版修改安装器的 PAM 定位逻辑 |
| `--status` 无法读取活动授权 | 普通用户无权读取 `/run/sumanager`（`0700 root`） | 使用 `sudo ./install.sh --status` |
| 系统更新后不再弹窗 | 包管理器覆盖了 `/etc/pam.d/su` 等文件 | 重新运行 `sudo ./install.sh` |
| `pkexec` 报 `Not authorized` | polkit 认证失败、取消或超时 | 确认 lxqt-policykit-agent 等 polkit agent 正在运行，并输入正确的用户密码；或改用终端 `sudo ./install.sh` |

---

## 开发与测试

### 运行测试

测试不需要 root，也不需要真实修改 `/etc/pam.d`，但会用到本机的 `/etc/pam.d` 副本、`libpam.so.0` 和 Linux `/proc`：

```bash
cd linux-su-manager
python3 -m unittest discover -s tests -v      # 30 项测试
```

测试特点：

- 使用 `QT_QPA_PLATFORM=offscreen` 在无头环境运行 PyQt6 对话框测试。
- 使用真实 `libpam`（`pam_start_confdir` + `pam_authenticate`）和 `pam_exec.so`、测试替身脚本验证允许 / 拒绝 / 回退三条 PAM 控制路径。
- 使用 Python 替身 `sumanager-ui` 脚本跑完整 `gate-prompt → UI → 状态/授权` 流程，不真正弹窗。
- 用 `--root <临时目录>` 在复制出来的假根目录中验证安装、重装、升级、状态、`--su-only`、缺失可选服务、卸载和备份。
- “可信显示发现”测试会 mock `euid=0` 读取真实的 `loginctl`；如果当前环境没有活动图形会话则自动跳过该测试。

运行环境要求：Ubuntu/Debian 风格 PAM 配置、Python ≥ 3.9、PyQt6、`libpam` 与 `pam_exec.so`。在缺少 `/etc/pam.d/su` 或 `@include common-auth` 的发行版上，安装器相关测试会失败。

### 手动测试安装器（不修改系统）

```bash
tmp=$(mktemp -d)
mkdir -p "$tmp/etc"
cp -a /etc/pam.d "$tmp/etc/pam.d"
./install.sh --root "$tmp"                 # 假根安装
./install.sh --root "$tmp" --status        # 查看状态
./install.sh --root "$tmp" --uninstall     # 卸载并还原假根 PAM
rm -rf "$tmp"
```

### 重新生成界面截图

```bash
QT_QPA_PLATFORM=offscreen python3 src/sumanager_ui.py --demo --screenshot docs/dialog.png
```

（`offscreen` 插件可能向 stderr 打印 `This plugin does not support raise()` 等无害提示。）

### 开发模式约定

- 非 root 运行时（测试/开发），助手会使用调用者的 `DISPLAY` / `XAUTHORITY` 等环境，并允许 `SUMANAGER_STATE_DIR`、`SUMANAGER_CONFIG` 覆盖状态与配置路径；生产模式（euid=0）完全忽略这些环境变量。
- 请保持运行时零第三方依赖（PyQt6 除外），界面文本使用中文；如需修改 PAM 控制逻辑，务必为本机保留 root 会话并先运行完整测试。

---

## 项目结构

```text
linux-su-manager/
├── LICENSE                     # GNU GPL v3 许可证全文
├── README.md
├── install.sh                  # 安装包装脚本：sudo ./install.sh
├── docs/
│   └── dialog.png              # 界面预览
├── src/
│   ├── sumanager_common.py     # 配置、/proc 进程解析、授权存储
│   ├── sumanager_pam.py        # PAM 助手（gate-prompt / gate-denied）
│   ├── sumanager_ui.py         # PyQt6 确认弹窗（含 --demo / --screenshot）
│   └── sumanager_install.py    # 安装 / 卸载 / 状态 / 校验（支持 --root 测试）
└── tests/
    └── test_sumanager.py       # 30 项 unittest
```

安装后的系统路径：

| 路径 | 说明 |
| --- | --- |
| `/usr/local/lib/sumanager/` | 已安装的助手与界面（root 所有） |
| `/etc/sumanager/sumanager.conf` | 配置文件 |
| `/etc/sumanager/pam-backup-*/` | 安装前 PAM 文件备份（root 所有，`0700`） |
| `/etc/sumanager/pam-cleanup-*/` | 卸载前 PAM 文件副本（root 所有，`0700`） |
| `/run/sumanager/` | 运行时目录（`0700 root`）：`grants.json` 已记住授权、`state/` 单次请求状态 |
| `/etc/tmpfiles.d/sumanager.conf` | 开机重建 `/run/sumanager` |
| `/etc/pam.d/su`、`/etc/pam.d/sudo`、`/etc/pam.d/sudo-i` | 插入 Linux SuManager 接入块的 PAM 配置 |

---

## 贡献

欢迎提交 Issue 和 Pull Request。提交前请：

1. 运行 `python3 -m unittest discover -s tests -v`，确保全部测试通过。
2. 如果改动涉及 PAM 控制流、权限分离或显示发现，请说明威胁模型和测试方法；不要降低故障时的回退安全性。
3. 保持实现简洁、只用 Python 标准库和 PyQt6，不引入联网或常驻进程。
4. 更新 README 中受影响的配置、行为和风险说明。

---

## 许可证

本项目采用 **GNU General Public License v3.0 或更高版本（GPL-3.0-or-later）** 授权，完整许可证全文见 [`LICENSE`](LICENSE)。

Linux SuManager 依赖以 GPL v3 / 商业双许可证发布的 PyQt6，因此采用 GPL 许可证与运行时依赖保持一致。你可以按照 GPL-3.0-or-later 的条款使用、修改和再分发本项目；分发修改版或二进制时需同时提供对应源代码并保留许可证声明。若需采用其他许可证或商业授权，请联系项目维护者。

Linux SuManager 与 Android、Magisk、KernelSU、APatch、Sentinel、hypr-uac、LXQt 等项目无关联；文中提及的项目名称和商标归各自所有者所有。
