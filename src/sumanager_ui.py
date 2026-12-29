#!/usr/bin/python3 -I
# SPDX-License-Identifier: GPL-3.0-or-later
"""Linux SuManager permission dialog (PyQt6).

Run by the PAM helper as the requesting desktop user.  Reads one JSON request
from stdin and writes one JSON decision to stdout:

    {"decision": "allow" | "deny" | "timeout", "remember": true | false}

Can also be previewed manually:

    sumanager-ui --demo [--timeout 30]
"""

from __future__ import annotations

import sys

sys.dont_write_bytecode = True

import json
import math
import os
import time

HERE = os.path.dirname(os.path.realpath(__file__))
if HERE not in sys.path:
    sys.path.insert(0, HERE)

from PyQt6.QtCore import QPointF, QRectF, Qt, QTimer
from PyQt6.QtGui import (
    QBrush,
    QColor,
    QCursor,
    QFont,
    QGuiApplication,
    QIcon,
    QLinearGradient,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
)
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QVBoxLayout,
)

DIALOG_STYLE = """
QDialog#PermissionDialog {
    background-color: #f4f6fb;
}
QLabel {
    background: transparent;
    color: #111827;
}
QLabel#TitleLabel {
    font-size: 20px;
    font-weight: bold;
    color: #0f172a;
}
QLabel#SubtitleLabel {
    font-size: 13px;
    color: #64748b;
}
QFrame#InfoCard {
    background-color: #ffffff;
    border: 1px solid #dbe2ec;
    border-radius: 12px;
}
QLabel#KeyLabel {
    font-size: 12px;
    color: #64748b;
}
QLabel#ValueLabel {
    font-size: 13px;
    color: #0f172a;
}
QLabel#CommandLabel {
    font-family: "Noto Sans Mono CJK SC", "DejaVu Sans Mono", monospace;
    font-size: 12px;
    color: #0f172a;
}
QLabel#ChainLabel {
    font-size: 12px;
    color: #475569;
}
QLabel#CountdownLabel {
    font-size: 12px;
    color: #64748b;
}
QPushButton#DenyButton {
    background-color: #ffffff;
    color: #1f2937;
    border: 1px solid #cbd5e1;
    border-radius: 8px;
    padding: 0 20px;
    min-width: 76px;
    min-height: 38px;
    font-size: 13px;
    font-weight: bold;
}
QPushButton#DenyButton:hover {
    background-color: #f1f5f9;
}
QPushButton#DenyButton:pressed {
    background-color: #e2e8f0;
}
QPushButton#DenyButton:focus {
    border: 2px solid #64748b;
}
QPushButton#AllowButton {
    background-color: #2563eb;
    color: #ffffff;
    border: 1px solid #2563eb;
    border-radius: 8px;
    padding: 0 20px;
    min-width: 76px;
    min-height: 38px;
    font-size: 13px;
    font-weight: bold;
}
QPushButton#AllowButton:hover {
    background-color: #1d4ed8;
    border-color: #1d4ed8;
}
QPushButton#AllowButton:pressed {
    background-color: #1e40af;
    border-color: #1e40af;
}
QPushButton#AllowButton:focus {
    border: 2px solid #93c5fd;
}
"""


def make_shield_pixmap(size: int = 54) -> QPixmap:
    """Draw the Linux SuManager shield/lock badge."""
    scale = 2
    pixmap = QPixmap(size * scale, size * scale)
    pixmap.setDevicePixelRatio(scale)
    pixmap.fill(Qt.GlobalColor.transparent)
    painter = QPainter(pixmap)
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
    painter.scale(size / 64.0, size / 64.0)

    gradient = QLinearGradient(QPointF(0, 0), QPointF(64, 64))
    gradient.setColorAt(0.0, QColor("#3b82f6"))
    gradient.setColorAt(1.0, QColor("#1d4ed8"))
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QBrush(gradient))
    painter.drawEllipse(QRectF(1, 1, 62, 62))

    shield = QPainterPath()
    shield.moveTo(32, 12)
    shield.cubicTo(37, 16, 43, 17.5, 48, 18)
    shield.lineTo(48, 31)
    shield.cubicTo(48, 41.5, 41.5, 48.5, 32, 53)
    shield.cubicTo(22.5, 48.5, 16, 41.5, 16, 31)
    shield.lineTo(16, 18)
    shield.cubicTo(21, 17.5, 27, 16, 32, 12)
    shield.closeSubpath()
    painter.setBrush(QColor("#ffffff"))
    painter.drawPath(shield)

    # Padlock shackle
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.setPen(
        QPen(
            QColor("#1d4ed8"),
            3.2,
            Qt.PenStyle.SolidLine,
            Qt.PenCapStyle.RoundCap,
            Qt.PenJoinStyle.RoundJoin,
        )
    )
    painter.drawArc(QRectF(25.5, 21, 13, 16), 0, 180 * 16)

    # Padlock body
    painter.setPen(Qt.PenStyle.NoPen)
    painter.setBrush(QColor("#1d4ed8"))
    painter.drawRoundedRect(QRectF(23, 30, 18, 15), 3, 3)

    # Keyhole
    painter.setBrush(QColor("#ffffff"))
    painter.drawEllipse(QRectF(30.3, 34.2, 3.4, 3.4))
    painter.drawRoundedRect(QRectF(31.2, 36.4, 1.6, 4.4), 0.8, 0.8)
    painter.end()
    return pixmap


def _clean(value, limit: int = 400) -> str:
    text = str(value if value is not None else "")
    text = "".join(ch if (ch >= " " and ch != "\x7f") else " " for ch in text)
    text = text.strip()
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _as_int(value, default: int = 0) -> int:
    try:
        return int(value)
    except (TypeError, ValueError):
        return default


def _format_duration(seconds: int) -> str:
    if seconds >= 60 and seconds % 60 == 0:
        return f"{seconds // 60} 分钟"
    return f"{seconds} 秒"


def _join_argv(argv) -> str:
    if not isinstance(argv, (list, tuple)):
        return ""
    parts = [_clean(item, 300) for item in argv[:24]]
    text = " ".join(part for part in parts if part)
    return _clean(text, 500)


def normalize_payload(payload: dict) -> dict:
    """Validate and sanitize the request payload from the PAM helper."""
    if not isinstance(payload, dict):
        raise ValueError("request payload must be a JSON object")
    app = payload.get("app") if isinstance(payload.get("app"), dict) else {}
    elevator = payload.get("elevator") if isinstance(payload.get("elevator"), dict) else {}
    raw_chain = payload.get("chain") if isinstance(payload.get("chain"), list) else []
    app_argv = app.get("argv") if isinstance(app.get("argv"), list) else []
    elevator_argv = elevator.get("argv") if isinstance(elevator.get("argv"), list) else []
    chain = []
    for item in raw_chain[:8]:
        if isinstance(item, dict):
            chain.append(
                {
                    "name": _clean(item.get("name") or "?", 80) or "?",
                    "pid": _as_int(item.get("pid"), 0),
                }
            )
    service = _clean(payload.get("service") or "?", 40) or "?"
    group = _clean(payload.get("service_group") or service, 40) or service
    return {
        "service": service,
        "service_group": group,
        "invoking_user": _clean(payload.get("invoking_user") or "未知用户", 64) or "未知用户",
        "target_user": _clean(payload.get("target_user") or "root", 64) or "root",
        "app": {
            "name": _clean(app.get("name") or "未知程序", 80) or "未知程序",
            "exe": _clean(app.get("exe") or "", 300),
            "pid": _as_int(app.get("pid"), 0),
            "argv": [_clean(item, 300) for item in app_argv[:24]],
        },
        "elevator": {
            "name": _clean(elevator.get("name") or group, 80) or group,
            "pid": _as_int(elevator.get("pid"), 0),
            "argv": [_clean(item, 300) for item in elevator_argv[:24]],
        },
        "command": _clean(payload.get("command") or group, 400) or group,
        "chain": chain,
        "timeout": max(0, min(600, _as_int(payload.get("timeout"), 30))),
        "remember_seconds": max(0, min(900, _as_int(payload.get("remember_seconds"), 0))),
    }


class PermissionDialog(QDialog):
    """Always-on-top confirmation dialog with Deny (default) and Allow."""

    def __init__(self, payload: dict, parent=None):
        super().__init__(parent)
        self.request = normalize_payload(payload)
        self.decision: str | None = None
        self.remember = False
        self._finished = False
        self._deadline: float | None = None
        self._timer: QTimer | None = None

        req = self.request
        self.setObjectName("PermissionDialog")
        self.setWindowTitle("Linux SuManager — 权限请求")
        self.setWindowFlags(
            Qt.WindowType.Dialog
            | Qt.WindowType.WindowStaysOnTopHint
            | Qt.WindowType.WindowTitleHint
            | Qt.WindowType.WindowCloseButtonHint
        )
        self.setWindowModality(Qt.WindowModality.ApplicationModal)
        self.setModal(True)
        self.setStyleSheet(DIALOG_STYLE)
        icon = make_shield_pixmap(54)
        self.setWindowIcon(QIcon(icon))

        root_layout = QVBoxLayout(self)
        root_layout.setContentsMargins(26, 22, 26, 20)
        root_layout.setSpacing(16)

        # --- Header ---------------------------------------------------------
        header = QHBoxLayout()
        header.setSpacing(14)
        icon_label = QLabel()
        icon_label.setPixmap(icon)
        icon_label.setFixedSize(54, 54)
        header.addWidget(icon_label, 0, Qt.AlignmentFlag.AlignTop)

        title_box = QVBoxLayout()
        title_box.setSpacing(4)
        title = QLabel("应用请求超级用户权限")
        title.setObjectName("TitleLabel")
        title.setTextFormat(Qt.TextFormat.PlainText)
        subtitle = QLabel(f"{req['invoking_user']} 正在请求以 {req['target_user']} 身份执行操作")
        subtitle.setObjectName("SubtitleLabel")
        subtitle.setTextFormat(Qt.TextFormat.PlainText)
        subtitle.setWordWrap(True)
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header.addLayout(title_box, 1)
        root_layout.addLayout(header)

        # --- Request details card ------------------------------------------
        card = QFrame()
        card.setObjectName("InfoCard")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(16, 13, 16, 13)
        card_layout.setSpacing(9)

        app = req["app"]
        app_text = app["name"]
        if app["pid"] > 0:
            app_text += f"（PID {app['pid']}）"
        app_label = self._value_label(app_text)
        app_tip_parts = []
        if app["exe"]:
            app_tip_parts.append(f"可执行文件：{app['exe']}")
        app_argv = _join_argv(app["argv"])
        if app_argv:
            app_tip_parts.append(f"命令行：{app_argv}")
        if app_tip_parts:
            app_label.setToolTip("\n".join(app_tip_parts))

        service_label = self._value_label(f"{req['service_group']}  →  {req['target_user']}")
        service_label.setToolTip(
            f"PAM 服务：{req['service']}\n目标用户：{req['target_user']}"
        )

        command_label = QLabel(req["command"])
        command_label.setObjectName("CommandLabel")
        command_label.setTextFormat(Qt.TextFormat.PlainText)
        command_label.setWordWrap(True)
        command_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        command_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        command_label.setToolTip(req["command"])

        chain_label = QLabel()
        chain_label.setObjectName("ChainLabel")
        chain_label.setTextFormat(Qt.TextFormat.PlainText)
        chain_label.setWordWrap(True)
        if req["chain"]:
            chain_text = "  →  ".join(
                f"{item['name']} ({item['pid']})" if item["pid"] else item["name"]
                for item in req["chain"]
            )
            chain_label.setText(chain_text)
            chain_label.setToolTip("进程调用链（由上层发起程序到本次提权进程）")
        else:
            chain_label.setText(f"{req['app']['name']}（PID {req['app']['pid']}）")
            chain_label.setToolTip("进程调用链")

        card_layout.addLayout(self._row("发起应用", app_label))
        card_layout.addLayout(self._row("请求方式", service_label))
        card_layout.addLayout(self._row("请求命令", command_label))
        card_layout.addLayout(self._row("进程链", chain_label))
        root_layout.addWidget(card)

        # --- Remember checkbox ---------------------------------------------
        self.remember_cb = QCheckBox(
            f"在本次登录中记住此选择（{_format_duration(req['remember_seconds'])}内不再询问相同命令）"
        )
        checkbox_font = QFont(self.font())
        checkbox_font.setPixelSize(12)
        self.remember_cb.setFont(checkbox_font)
        self.remember_cb.setChecked(False)
        self.remember_cb.setToolTip(
            "仅对此应用发起的同一条精确命令生效，最长 15 分钟，重启或注销后失效。\n"
            "勾选后点击“拒绝”也会记住本次拒绝。"
        )
        root_layout.addWidget(self.remember_cb)
        if req["remember_seconds"] <= 0:
            self.remember_cb.hide()

        # --- Footer ---------------------------------------------------------
        footer = QHBoxLayout()
        footer.setSpacing(10)
        self.countdown_label = QLabel("等待你的选择")
        self.countdown_label.setObjectName("CountdownLabel")
        self.countdown_label.setTextFormat(Qt.TextFormat.PlainText)
        footer.addWidget(self.countdown_label, 1)

        self.deny_btn = QPushButton("拒绝")
        self.deny_btn.setObjectName("DenyButton")
        self.deny_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.deny_btn.setDefault(True)
        self.deny_btn.setAutoDefault(True)
        self.deny_btn.clicked.connect(self._on_deny)

        self.allow_btn = QPushButton("允许")
        self.allow_btn.setObjectName("AllowButton")
        self.allow_btn.setCursor(QCursor(Qt.CursorShape.PointingHandCursor))
        self.allow_btn.setAutoDefault(True)
        self.allow_btn.clicked.connect(self._on_allow)

        footer.addWidget(self.deny_btn, 0)
        footer.addWidget(self.allow_btn, 0)
        root_layout.addLayout(footer)

        self.setTabOrder(self.remember_cb, self.deny_btn)
        self.setTabOrder(self.deny_btn, self.allow_btn)
        self.deny_btn.setFocus()

        self.setFixedWidth(600)
        self.adjustSize()

    def _value_label(self, text: str) -> QLabel:
        label = QLabel(text)
        label.setObjectName("ValueLabel")
        label.setTextFormat(Qt.TextFormat.PlainText)
        label.setWordWrap(True)
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        return label

    @staticmethod
    def _row(key: str, value_widget) -> QHBoxLayout:
        row = QHBoxLayout()
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(12)
        key_label = QLabel(key)
        key_label.setObjectName("KeyLabel")
        key_label.setFixedWidth(64)
        key_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        row.addWidget(key_label, 0)
        row.addWidget(value_widget, 1)
        return row

    # -- Behaviour -----------------------------------------------------------

    def showEvent(self, event) -> None:  # noqa: N802 (Qt naming)
        super().showEvent(event)
        self._place_window()
        if self._deadline is None and self.request["timeout"] > 0:
            self._deadline = time.monotonic() + self.request["timeout"]
            self._timer = QTimer(self)
            self._timer.setInterval(200)
            self._timer.timeout.connect(self._tick)
            self._timer.start()
            self._update_countdown_text()
        QTimer.singleShot(0, self._raise_and_activate)
        QTimer.singleShot(150, self._raise_and_activate)

    def _place_window(self) -> None:
        screen = QGuiApplication.screenAt(QCursor.pos()) or QGuiApplication.primaryScreen()
        if screen is None:
            return
        area = screen.availableGeometry()
        frame = self.frameGeometry()
        frame.moveCenter(area.center())
        self.move(frame.topLeft())

    def _raise_and_activate(self) -> None:
        if self._finished:
            return
        self.raise_()
        self.activateWindow()

    def _update_countdown_text(self) -> None:
        if self._deadline is None:
            self.countdown_label.setText("等待你的选择")
            return
        remaining = self._deadline - time.monotonic()
        if remaining > 0:
            seconds = max(1, math.ceil(remaining))
            self.countdown_label.setText(f"将在 {seconds} 秒后自动拒绝")
        else:
            self.countdown_label.setText("已超时，请求被自动拒绝")

    def _tick(self) -> None:
        if self._finished:
            return
        if self._deadline is not None and time.monotonic() >= self._deadline:
            self._update_countdown_text()
            self._finish("timeout", remember_allowed=False)
        else:
            self._update_countdown_text()

    def _on_allow(self) -> None:
        self._finish("allow", remember_allowed=True)

    def _on_deny(self) -> None:
        self._finish("deny", remember_allowed=True)

    def _finish(self, decision: str, remember_allowed: bool = True, close_dialog: bool = True) -> None:
        if self._finished:
            return
        self._finished = True
        if self._timer is not None:
            self._timer.stop()
        self.decision = decision
        checked = bool(self.remember_cb.isChecked()) if self.request["remember_seconds"] > 0 else False
        self.remember = bool(remember_allowed and checked and decision in ("allow", "deny"))
        if close_dialog:
            self.accept()

    def closeEvent(self, event) -> None:  # noqa: N802
        self._finish("deny", remember_allowed=False, close_dialog=False)
        event.accept()

    def reject(self) -> None:
        # Esc key / programmatic reject: closing the dialog means Deny and
        # never remembers the choice.
        self._finish("deny", remember_allowed=False, close_dialog=False)
        super().reject()

    def result_payload(self) -> dict:
        return {"decision": self.decision or "deny", "remember": bool(self.remember)}


def build_demo_payload() -> dict:
    return {
        "service": "su",
        "service_group": "su",
        "invoking_user": "alice",
        "target_user": "root",
        "app": {
            "name": "lxterminal",
            "exe": "/usr/bin/lxterminal",
            "pid": 2345,
            "argv": ["lxterminal"],
        },
        "elevator": {"name": "su", "pid": 4567, "argv": ["su", "-c", "id"]},
        "command": "su -c id",
        "chain": [
            {"name": "lxqt-session", "pid": 1471},
            {"name": "lxterminal", "pid": 2345},
            {"name": "bash", "pid": 3456},
            {"name": "su", "pid": 4567},
        ],
        "timeout": 30,
        "remember_seconds": 300,
    }


def _create_app() -> QApplication:
    app = QApplication.instance()
    if app is None:
        app = QApplication(sys.argv[:1])
    app.setApplicationName("Linux SuManager")
    app.setStyle("Fusion")
    font = QFont()
    font.setFamilies(["Noto Sans CJK SC", "Noto Sans", "DejaVu Sans"])
    font.setPixelSize(13)
    app.setFont(font)
    return app


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if "-h" in args or "--help" in args:
        print(
            "Usage:\n"
            "  sumanager-ui                 read request JSON on stdin, print decision JSON\n"
            "  sumanager-ui --demo [--timeout N]   preview the dialog with sample data\n"
            "  sumanager-ui --demo --screenshot PATH  render the preview to a PNG (needs a display or QT_QPA_PLATFORM=offscreen)"
        )
        return 0

    demo = "--demo" in args
    timeout_override = None
    screenshot_path = None
    try:
        if "--timeout" in args:
            timeout_override = int(args[args.index("--timeout") + 1])
        if "--screenshot" in args:
            screenshot_path = args[args.index("--screenshot") + 1]
    except (IndexError, ValueError):
        sys.stderr.write("sumanager-ui: invalid --timeout/--screenshot argument\n")
        return 2

    if demo:
        payload = build_demo_payload()
    else:
        raw = sys.stdin.read()
        if not raw.strip():
            sys.stderr.write("sumanager-ui: empty request on stdin\n")
            return 2
        try:
            payload = json.loads(raw)
        except ValueError as exc:
            sys.stderr.write(f"sumanager-ui: invalid request JSON: {exc}\n")
            return 2
        if not isinstance(payload, dict):
            sys.stderr.write("sumanager-ui: request must be a JSON object\n")
            return 2
    if timeout_override is not None:
        payload["timeout"] = timeout_override

    # The dialog uses the Fusion style plus its own stylesheet; a desktop
    # platform theme (e.g. lxqt) can override colors/indicators unexpectedly.
    os.environ.pop("QT_QPA_PLATFORMTHEME", None)
    app = _create_app()
    dialog = PermissionDialog(payload)

    if screenshot_path:
        dialog.show()
        deadline = time.monotonic() + 0.25
        while time.monotonic() < deadline:
            app.processEvents()
            time.sleep(0.01)
        dialog._finish("deny", remember_allowed=False, close_dialog=False)
        dialog.grab().save(screenshot_path)
        return 0

    dialog.exec()
    sys.stdout.write(json.dumps(dialog.result_payload(), ensure_ascii=False) + "\n")
    sys.stdout.flush()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
