"""Two-Tier Vault Lock/Setup Gate widget (Setup, 4-digit PIN with 5-fail fuse, Long Master Key)."""
from __future__ import annotations

from pathlib import Path
import re
import secrets
from typing import Optional

from PySide6 import QtCore, QtGui, QtWidgets

from auth import TwoTierVaultAuth
from db import AuditDB
from gui import get_data_paths, log_audit_event, make_svg_icon, pipe_call, run_in_worker
from vault_crypto import load_public_key, migrate_plaintext_jpgs_to_jenc

PIN_RE = re.compile(r"^\d{4}$")
GEN_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789abcdefghjkmnpqrstuvwxyz"


class _PinDigitEdit(QtWidgets.QLineEdit):
    backspaceEmpty = QtCore.Signal()
    pastedDigits = QtCore.Signal(str)

    def keyPressEvent(self, event: QtGui.QKeyEvent) -> None:
        if event.key() == QtCore.Qt.Key.Key_Backspace and not self.text():
            self.backspaceEmpty.emit()
            return
        if event.matches(QtGui.QKeySequence.StandardKey.Paste):
            cb = QtWidgets.QApplication.clipboard()
            if cb is not None:
                digits = re.sub(r"\D", "", cb.text() or "")[:4]
                if digits:
                    self.pastedDigits.emit(digits)
                    return
        super().keyPressEvent(event)


class AuthGateWidget(QtWidgets.QWidget):
    unlocked = QtCore.Signal(bytes)  # Emits 32-byte X25519 private key in RAM

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self._busy = False
        self._mode = "pin"
        self._pin_armed = False
        self._initialized = False
        self._shake_anim: Optional[QtCore.QPropertyAnimation] = None
        self._build_ui()
        self.refresh_state()

    def _auth(self) -> TwoTierVaultAuth:
        return TwoTierVaultAuth(get_data_paths()["data_dir"])

    def _build_ui(self) -> None:
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(24, 24, 24, 24)
        outer.addStretch(1)

        row_center = QtWidgets.QHBoxLayout()
        row_center.addStretch(1)

        self.card = QtWidgets.QFrame()
        self.card.setObjectName("AuthCard")
        self.card.setFixedWidth(420)
        card_lay = QtWidgets.QVBoxLayout(self.card)
        card_lay.setContentsMargins(28, 30, 28, 26)
        card_lay.setSpacing(12)

        # Header badge + title
        self.lbl_icon = QtWidgets.QLabel()
        self.lbl_icon.setFixedSize(46, 46)
        self.lbl_icon.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.lbl_icon.setStyleSheet(
            "background: qlineargradient(x1:0,y1:0,x2:0,y2:1,stop:0 #2997FF, stop:1 #0071E3);"
            "border-radius: 13px;"
        )
        shield = make_svg_icon(
            '<path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>',
            color="#FFFFFF",
            size=22,
            stroke_width=2.1,
        )
        self.lbl_icon.setPixmap(shield.pixmap(22, 22))
        icon_row = QtWidgets.QHBoxLayout()
        icon_row.addStretch(1)
        icon_row.addWidget(self.lbl_icon)
        icon_row.addStretch(1)
        card_lay.addLayout(icon_row)

        self.lbl_title = QtWidgets.QLabel("安全验证")
        self.lbl_title.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.lbl_title.setStyleSheet("font-size: 20px; font-weight: 700;")
        self.lbl_desc = QtWidgets.QLabel("正在检测本地加密保管库状态...")
        self.lbl_desc.setObjectName("MutedLabel")
        self.lbl_desc.setWordWrap(True)
        self.lbl_desc.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        card_lay.addWidget(self.lbl_title)
        card_lay.addWidget(self.lbl_desc)

        self.stack = QtWidgets.QStackedWidget()
        card_lay.addWidget(self.stack)

        # --- Pane 0: Setup ---
        self.pane_setup = QtWidgets.QWidget()
        sl = QtWidgets.QVBoxLayout(self.pane_setup)
        sl.setContentsMargins(0, 6, 0, 0)
        sl.setSpacing(10)

        banner = QtWidgets.QFrame()
        banner.setObjectName("InfoBanner")
        bl = QtWidgets.QVBoxLayout(banner)
        bl.setContentsMargins(12, 10, 12, 10)
        banner_lbl = QtWidgets.QLabel(
            "双层加密机制：屏幕与抓拍图像在内存中经 X25519 + AES-256-GCM 加密后写入磁盘。"
            "恢复主密钥用于保护底层私钥，4 位 PIN 码用于日常快速解锁；连续输入错误 5 次将自动停用快捷解锁并触发抓拍。请妥善保管恢复主密钥。"
        )
        banner_lbl.setWordWrap(True)
        banner_lbl.setStyleSheet("font-size: 12px;")
        bl.addWidget(banner_lbl)
        sl.addWidget(banner)

        mk_top = QtWidgets.QHBoxLayout()
        mk_lbl = QtWidgets.QLabel("1. 恢复主密钥（至少 12 位）")
        mk_lbl.setObjectName("MutedLabel")
        self.btn_gen_master = QtWidgets.QPushButton("随机生成 24 位")
        self.btn_gen_master.setObjectName("LinkButton")
        self.btn_copy_master = QtWidgets.QPushButton("复制密钥")
        self.btn_copy_master.setObjectName("LinkButton")
        mk_top.addWidget(mk_lbl)
        mk_top.addStretch(1)
        mk_top.addWidget(self.btn_gen_master)
        mk_top.addWidget(self.btn_copy_master)
        sl.addLayout(mk_top)

        self.edt_setup_master = QtWidgets.QLineEdit()
        self.edt_setup_master.setPlaceholderText("请输入至少 12 位恢复主密钥，或点击随机生成")
        sl.addWidget(self.edt_setup_master)

        pin_lbl = QtWidgets.QLabel("2. 日常 4 位快捷 PIN 码")
        pin_lbl.setObjectName("MutedLabel")
        sl.addWidget(pin_lbl)

        pin_pair = QtWidgets.QHBoxLayout()
        pin_pair.setSpacing(8)
        pin_val = QtGui.QRegularExpressionValidator(QtCore.QRegularExpression(r"\d{0,4}"))
        self.edt_setup_pin1 = QtWidgets.QLineEdit()
        self.edt_setup_pin1.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.edt_setup_pin1.setMaxLength(4)
        self.edt_setup_pin1.setValidator(pin_val)
        self.edt_setup_pin1.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.edt_setup_pin1.setPlaceholderText("输入 4 位数字")

        self.edt_setup_pin2 = QtWidgets.QLineEdit()
        self.edt_setup_pin2.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.edt_setup_pin2.setMaxLength(4)
        self.edt_setup_pin2.setValidator(pin_val)
        self.edt_setup_pin2.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.edt_setup_pin2.setPlaceholderText("确认 4 位数字")
        pin_pair.addWidget(self.edt_setup_pin1)
        pin_pair.addWidget(self.edt_setup_pin2)
        sl.addLayout(pin_pair)

        self.lbl_setup_err = QtWidgets.QLabel("")
        self.lbl_setup_err.setObjectName("ErrorLabel")
        self.lbl_setup_err.setWordWrap(True)
        self.lbl_setup_err.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        sl.addWidget(self.lbl_setup_err)

        self.btn_submit_setup = QtWidgets.QPushButton("启用加密并进入")
        self.btn_submit_setup.setObjectName("PrimaryButton")
        self.btn_submit_setup.setMinimumHeight(40)
        sl.addWidget(self.btn_submit_setup)
        self.stack.addWidget(self.pane_setup)

        # --- Pane 1: 4-Digit PIN ---
        self.pane_pin = QtWidgets.QWidget()
        pl = QtWidgets.QVBoxLayout(self.pane_pin)
        pl.setContentsMargins(0, 12, 0, 0)
        pl.setSpacing(12)

        self.pin_boxes_wrap = QtWidgets.QWidget()
        pb_lay = QtWidgets.QHBoxLayout(self.pin_boxes_wrap)
        pb_lay.setContentsMargins(0, 4, 0, 4)
        pb_lay.setSpacing(14)
        pb_lay.addStretch(1)

        self.pin_boxes: list[_PinDigitEdit] = []
        digit_val = QtGui.QRegularExpressionValidator(QtCore.QRegularExpression(r"\d?"))
        for idx in range(4):
            box = _PinDigitEdit()
            box.setObjectName("PinBox")
            box.setFixedSize(56, 62)
            box.setMaxLength(1)
            box.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
            box.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
            box.setValidator(digit_val)
            box.textChanged.connect(lambda txt, i=idx: self._on_pin_box_changed(i, txt))
            box.backspaceEmpty.connect(lambda i=idx: self._on_pin_backspace(i))
            box.pastedDigits.connect(self._on_pin_pasted)
            self.pin_boxes.append(box)
            pb_lay.addWidget(box)
        pb_lay.addStretch(1)
        pl.addWidget(self.pin_boxes_wrap)

        self.lbl_pin_err = QtWidgets.QLabel("")
        self.lbl_pin_err.setObjectName("ErrorLabel")
        self.lbl_pin_err.setWordWrap(True)
        self.lbl_pin_err.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        pl.addWidget(self.lbl_pin_err)

        self.btn_go_master = QtWidgets.QPushButton("使用恢复主密钥解锁")
        self.btn_go_master.setObjectName("LinkButton")
        pl.addWidget(self.btn_go_master, alignment=QtCore.Qt.AlignmentFlag.AlignCenter)
        self.stack.addWidget(self.pane_pin)

        # --- Pane 2: Master Key ---
        self.pane_master = QtWidgets.QWidget()
        ml = QtWidgets.QVBoxLayout(self.pane_master)
        ml.setContentsMargins(0, 8, 0, 0)
        ml.setSpacing(10)

        self.edt_login_master = QtWidgets.QLineEdit()
        self.edt_login_master.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.edt_login_master.setPlaceholderText("输入恢复主密钥（至少 12 位）")
        ml.addWidget(self.edt_login_master)

        self.edt_rearm_pin = QtWidgets.QLineEdit()
        self.edt_rearm_pin.setEchoMode(QtWidgets.QLineEdit.EchoMode.Password)
        self.edt_rearm_pin.setMaxLength(4)
        self.edt_rearm_pin.setValidator(pin_val)
        self.edt_rearm_pin.setPlaceholderText("重新设置 4 位快捷 PIN（选填，留空仅本次解锁）")
        ml.addWidget(self.edt_rearm_pin)

        self.lbl_master_err = QtWidgets.QLabel("")
        self.lbl_master_err.setObjectName("ErrorLabel")
        self.lbl_master_err.setWordWrap(True)
        self.lbl_master_err.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        ml.addWidget(self.lbl_master_err)

        self.btn_submit_master = QtWidgets.QPushButton("验证并解锁")
        self.btn_submit_master.setObjectName("PrimaryButton")
        self.btn_submit_master.setMinimumHeight(40)
        ml.addWidget(self.btn_submit_master)

        self.btn_back_pin = QtWidgets.QPushButton("返回快捷密码解锁")
        self.btn_back_pin.setObjectName("LinkButton")
        ml.addWidget(self.btn_back_pin, alignment=QtCore.Qt.AlignmentFlag.AlignCenter)
        self.stack.addWidget(self.pane_master)

        row_center.addWidget(self.card)
        row_center.addStretch(1)
        outer.addLayout(row_center)
        outer.addStretch(1)

        # Connections
        self.btn_gen_master.clicked.connect(self._generate_master_key)
        self.btn_copy_master.clicked.connect(self._copy_master_key)
        self.btn_submit_setup.clicked.connect(self._on_submit_setup)
        self.btn_go_master.clicked.connect(lambda: self.show_mode("master"))
        self.btn_back_pin.clicked.connect(lambda: self.show_mode("pin"))
        self.btn_submit_master.clicked.connect(self._on_submit_master)
        self.edt_login_master.returnPressed.connect(self._on_submit_master)
        self.edt_rearm_pin.returnPressed.connect(self._on_submit_master)

    def refresh_state(self) -> None:
        auth = self._auth()
        self._initialized = auth.is_initialized()
        self._pin_armed = auth.is_pin_armed()
        if not self._initialized:
            self.show_mode("setup")
        elif self._pin_armed:
            self.show_mode("pin")
        else:
            self.show_mode("master")

    def show_mode(self, mode: str) -> None:
        self._mode = mode
        self.lbl_setup_err.setText("")
        self.lbl_pin_err.setText("")
        self.lbl_master_err.setText("")
        if mode == "setup":
            self.stack.setCurrentWidget(self.pane_setup)
            self.lbl_title.setText("初始化加密保管库")
            self.lbl_desc.setText("后台仅使用公钥写入加密数据，私钥仅在解锁后暂存于内存")
            self.edt_setup_master.setFocus()
        elif mode == "pin":
            self.stack.setCurrentWidget(self.pane_pin)
            self.lbl_title.setText("输入快捷密码")
            self.lbl_desc.setText("15 分钟无操作自动锁定 · 连续输错 5 次将停用快捷密码")
            self._clear_pin_boxes()
            self.pin_boxes[0].setFocus()
        else:
            self.stack.setCurrentWidget(self.pane_master)
            self.lbl_title.setText("使用恢复主密钥解锁")
            self.lbl_desc.setText(
                "输入恢复主密钥以解锁，可同时重置 4 位快捷密码"
                if self._pin_armed
                else "快捷密码已锁定或停用，请输入恢复主密钥"
            )
            self.btn_back_pin.setVisible(self._pin_armed)
            self.edt_login_master.setFocus()

    def _clear_pin_boxes(self) -> None:
        for b in self.pin_boxes:
            b.blockSignals(True)
            b.clear()
            b.blockSignals(False)

    def _on_pin_box_changed(self, idx: int, txt: str) -> None:
        if self._busy:
            return
        clean = re.sub(r"\D", "", txt)
        if clean != txt:
            self.pin_boxes[idx].blockSignals(True)
            self.pin_boxes[idx].setText(clean[-1:] if clean else "")
            self.pin_boxes[idx].blockSignals(False)
        if clean and idx < 3:
            self.pin_boxes[idx + 1].setFocus()
        full = "".join(b.text() for b in self.pin_boxes)
        if len(full) == 4:
            self.submit_pin(full)

    def _on_pin_backspace(self, idx: int) -> None:
        if idx > 0:
            self.pin_boxes[idx - 1].clear()
            self.pin_boxes[idx - 1].setFocus()

    def _on_pin_pasted(self, digits: str) -> None:
        for i, ch in enumerate(digits[:4]):
            self.pin_boxes[i].blockSignals(True)
            self.pin_boxes[i].setText(ch)
            self.pin_boxes[i].blockSignals(False)
        if len(digits) == 4:
            self.submit_pin(digits)
        elif digits:
            self.pin_boxes[min(3, len(digits))].setFocus()

    def _shake_pin_boxes(self) -> None:
        origin = self.pin_boxes_wrap.pos()
        anim = QtCore.QPropertyAnimation(self.pin_boxes_wrap, b"pos", self)
        anim.setDuration(280)
        anim.setKeyValueAt(0.0, origin)
        anim.setKeyValueAt(0.2, origin + QtCore.QPoint(-8, 0))
        anim.setKeyValueAt(0.4, origin + QtCore.QPoint(8, 0))
        anim.setKeyValueAt(0.6, origin + QtCore.QPoint(-5, 0))
        anim.setKeyValueAt(0.8, origin + QtCore.QPoint(5, 0))
        anim.setKeyValueAt(1.0, origin)
        anim.start()
        self._shake_anim = anim

    def _generate_master_key(self) -> None:
        raw = "".join(secrets.choice(GEN_ALPHABET) for _ in range(24))
        formatted = "-".join(raw[i : i + 4] for i in range(0, len(raw), 4))
        self.edt_setup_master.setText(formatted)

    def _copy_master_key(self) -> None:
        val = self.edt_setup_master.text().strip()
        if not val:
            return
        cb = QtWidgets.QApplication.clipboard()
        if cb is not None:
            cb.setText(val)
            # Clear clipboard automatically after 60s if it still holds the copied Master Key
            QtCore.QTimer.singleShot(60_000, lambda copied=val: self._clear_clipboard_if_matches(copied))
        self.lbl_setup_err.setObjectName("SuccessLabel")
        self.lbl_setup_err.style().unpolish(self.lbl_setup_err)
        self.lbl_setup_err.style().polish(self.lbl_setup_err)
        self.lbl_setup_err.setText("已复制恢复主密钥（60 秒后将自动清空剪贴板），请妥善保存")

    @staticmethod
    def _clear_clipboard_if_matches(expected: str) -> None:
        try:
            cb = QtWidgets.QApplication.clipboard()
            if cb is not None and cb.text() == expected:
                cb.clear()
        except Exception:
            pass

    def _set_setup_error(self, msg: str) -> None:
        self.lbl_setup_err.setObjectName("ErrorLabel")
        self.lbl_setup_err.style().unpolish(self.lbl_setup_err)
        self.lbl_setup_err.style().polish(self.lbl_setup_err)
        self.lbl_setup_err.setText(msg)

    def _on_submit_setup(self) -> None:
        mk = self.edt_setup_master.text().strip()
        p1 = self.edt_setup_pin1.text().strip()
        p2 = self.edt_setup_pin2.text().strip()
        if len(mk) < 12:
            self._set_setup_error("恢复主密钥至少需要 12 位字符")
            return
        if not PIN_RE.match(p1):
            self._set_setup_error("快捷密码须为 4 位数字")
            return
        if p1 != p2:
            self._set_setup_error("两次输入的 4 位密码不一致")
            return
        self.setup(mk, p1)

    def setup(self, master_key: str, pin: str) -> None:
        if self._busy:
            return
        self._busy = True
        self.btn_submit_setup.setEnabled(False)
        self.btn_submit_setup.setText("正在生成 X25519 密钥并加密历史画面...")
        self._set_setup_error("")

        def _work():
            paths = get_data_paths()
            auth = TwoTierVaultAuth(paths["data_dir"])
            ok, msg, priv_raw = auth.setup_vault(master_key, pin)
            if not ok or priv_raw is None:
                return (False, msg, None, 0)
            migrated = 0
            pub = load_public_key(auth.pub_path)
            if pub is not None:
                db = AuditDB(paths["db_path"])
                try:
                    migrated = migrate_plaintext_jpgs_to_jenc(db, pub, paths["frames_dir"])
                finally:
                    db.close()
            pipe_call({"cmd": "vault_reload"}, timeout=2.0)
            log_audit_event(
                "VAULT_INIT",
                "info",
                f"已启用双层密钥加密（X25519+AES-256-GCM），历史 {migrated} 帧已加密迁移",
            )
            return (True, "ok", priv_raw, migrated)

        def _done(res):
            self._busy = False
            self.btn_submit_setup.setEnabled(True)
            self.btn_submit_setup.setText("启用加密并进入")
            ok, msg, priv_raw, _ = res
            if not ok or priv_raw is None:
                self._set_setup_error(msg or "初始化失败")
                return
            self.edt_setup_master.clear()
            self.edt_setup_pin1.clear()
            self.edt_setup_pin2.clear()
            self._initialized = True
            self._pin_armed = True
            self.unlocked.emit(priv_raw)

        def _err(err_txt: str):
            self._busy = False
            self.btn_submit_setup.setEnabled(True)
            self.btn_submit_setup.setText("启用加密并进入")
            self._set_setup_error(f"初始化异常: {err_txt.splitlines()[0]}")

        run_in_worker(_work, _done, _err, parent=self)

    def submit_pin(self, pin: str) -> None:
        if self._busy:
            return
        self._busy = True
        self.lbl_pin_err.setText("")

        def _work():
            auth = self._auth()
            ok, msg, priv_raw, wiped = auth.login_with_pin(pin)
            if not ok or priv_raw is None:
                if wiped:
                    log_audit_event("WEB_PIN_WIPED", "alert", f"警告：{msg}")
                    pipe_call(
                        {
                            "cmd": "camera_trigger",
                            "trigger": "pin_fuse",
                            "summary": "连续 5 次输入错误快捷密码，触发安全锁定",
                            "urgent": True,
                        },
                        timeout=2.0,
                    )
                    pipe_call({"cmd": "trigger_frame", "reason": "unlock"}, timeout=2.0)
                else:
                    log_audit_event("WEB_AUTH_FAIL", "warn", f"快捷密码验证失败：{msg}")
            return (ok, msg, priv_raw, wiped, auth.is_pin_armed())

        def _done(res):
            self._busy = False
            ok, msg, priv_raw, wiped, pin_armed = res
            self._pin_armed = bool(pin_armed)
            self._clear_pin_boxes()
            if not ok or priv_raw is None:
                if not pin_armed or wiped:
                    self.show_mode("master")
                    self.lbl_master_err.setText(msg or "快捷密码已锁定，请使用恢复主密钥解锁")
                else:
                    self.lbl_pin_err.setText(msg or "密码错误")
                    self._shake_pin_boxes()
                    self.pin_boxes[0].setFocus()
                return
            self.unlocked.emit(priv_raw)

        def _err(err_txt: str):
            self._busy = False
            self._clear_pin_boxes()
            self.lbl_pin_err.setText(f"验证异常: {err_txt.splitlines()[0]}")
            self.pin_boxes[0].setFocus()

        run_in_worker(_work, _done, _err, parent=self)

    def _on_submit_master(self) -> None:
        mk = self.edt_login_master.text().strip()
        new_pin = self.edt_rearm_pin.text().strip() or None
        self.submit_master(mk, new_pin=new_pin)

    def submit_master(self, master_key: str, new_pin: Optional[str] = None) -> None:
        if self._busy:
            return
        self._busy = True
        self.btn_submit_master.setEnabled(False)
        self.btn_submit_master.setText("正在验证恢复主密钥...")
        self.lbl_master_err.setText("")

        def _work():
            auth = self._auth()
            ok, msg, priv_raw, wait = auth.login_with_master(master_key, new_pin=new_pin)
            if not ok or priv_raw is None:
                sev = "alert" if wait > 0 else "warn"
                log_audit_event("WEB_MASTER_FAIL", sev, f"恢复主密钥验证失败：{msg}")
                if wait > 0:
                    pipe_call({"cmd": "trigger_frame", "reason": "unlock"}, timeout=2.0)
            elif new_pin:
                log_audit_event("VAULT_PIN_ARMED", "info", "已通过恢复主密钥解锁并重新启用 4 位快捷密码")
            return (ok, msg, priv_raw, wait, auth.is_pin_armed())

        def _done(res):
            self._busy = False
            self.btn_submit_master.setEnabled(True)
            self.btn_submit_master.setText("验证并解锁")
            ok, msg, priv_raw, wait, pin_armed = res
            self._pin_armed = bool(pin_armed)
            if not ok or priv_raw is None:
                self.lbl_master_err.setText(msg or "恢复主密钥验证失败")
                return
            self.edt_login_master.clear()
            self.edt_rearm_pin.clear()
            self.unlocked.emit(priv_raw)

        def _err(err_txt: str):
            self._busy = False
            self.btn_submit_master.setEnabled(True)
            self.btn_submit_master.setText("验证并解锁")
            self.lbl_master_err.setText(f"验证异常: {err_txt.splitlines()[0]}")

        run_in_worker(_work, _done, _err, parent=self)
