"""View 3: Visitor Camera Gallery (bounded lazy visible thumbnails + R14 safe deletion)."""
from __future__ import annotations

from collections import OrderedDict
from typing import Any, Dict, List, Optional, Tuple
import weakref

from PySide6 import QtCore, QtGui, QtWidgets
try:
    import shiboken6
except ImportError:
    shiboken6 = None

from db import AuditDB
from gui import format_datetime, get_data_paths, pipe_call, run_in_worker
from gui.theme import get_theme_colors
from vault_crypto import decrypt_frame_bytes

CAM_TRIG_LABELS = {
    "idle_resume": "静置恢复",
    "unlock_wake": "解锁唤醒",
    "usb_plug": "外设接入",
    "pin_fuse": "密码熔断",
    "manual_test": "手动测试",
}

CAM_TRIG_BADGE_COLORS = {
    "idle_resume": "rgba(0, 113, 227, 220)",
    "unlock_wake": "rgba(175, 82, 222, 220)",
    "usb_plug": "rgba(255, 59, 48, 230)",
    "pin_fuse": "rgba(255, 59, 48, 230)",
    "manual_test": "rgba(28, 28, 30, 196)",
}

_MAX_CONCURRENT_THUMBS = 4


class _ThumbLabel(QtWidgets.QLabel):
    clicked = QtCore.Signal()

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self.setFixedHeight(168)
        self.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
        self.setCursor(QtCore.Qt.CursorShape.PointingHandCursor)
        self.setStyleSheet(
            "background-color: #111113; border-top-left-radius: 14px; border-top-right-radius: 14px; color: #A1A1A6;"
        )
        self.setText("等待加载...")

    def mousePressEvent(self, event: QtGui.QMouseEvent) -> None:
        if event.button() == QtCore.Qt.MouseButton.LeftButton:
            self.clicked.emit()
        super().mousePressEvent(event)


class CameraView(QtWidgets.QWidget):
    jumpToTimestamp = QtCore.Signal(str, float)
    zoomRequested = QtCore.Signal(QtGui.QPixmap)
    openSettingsRequested = QtCore.Signal()
    dataChanged = QtCore.Signal()

    def __init__(self, parent: Optional[QtWidgets.QWidget] = None):
        super().__init__(parent)
        self._photos: List[Dict[str, Any]] = []
        self._filter: str = "all"
        self._priv_raw: Optional[bytes] = None
        self._colors: Dict[str, str] = get_theme_colors("light")
        self._thumb_cache: OrderedDict[str, QtGui.QPixmap] = OrderedDict()
        self._render_gen: int = 0
        self._cols: int = 3
        self._thumb_in_flight: int = 0
        self._pending_thumbs: List[Tuple[QtWidgets.QFrame, _ThumbLabel, str]] = []
        self._queued_rels: set[str] = set()
        self._build_ui()

    def _build_ui(self) -> None:
        outer = QtWidgets.QVBoxLayout(self)
        outer.setContentsMargins(0, 0, 0, 0)

        self.scroll = QtWidgets.QScrollArea()
        self.scroll.setWidgetResizable(True)
        self.scroll.setFrameShape(QtWidgets.QFrame.Shape.NoFrame)
        self.scroll.verticalScrollBar().valueChanged.connect(self._schedule_visible_thumbs)

        content = QtWidgets.QWidget()
        content.setObjectName("ScrollContent")
        cl = QtWidgets.QVBoxLayout(content)
        cl.setContentsMargins(26, 22, 26, 30)
        cl.setSpacing(14)

        head = QtWidgets.QHBoxLayout()
        head.setSpacing(12)
        title_col = QtWidgets.QVBoxLayout()
        title_col.setSpacing(3)
        h1 = QtWidgets.QLabel("摄像头抓拍")
        h1.setObjectName("TitleH1")
        self.lbl_summary = QtWidgets.QLabel("加密抓拍记录 · 点击缩略图可放大查看或定位当时屏幕画面")
        self.lbl_summary.setObjectName("MutedLabel")
        self.lbl_summary.setWordWrap(True)
        title_col.addWidget(h1)
        title_col.addWidget(self.lbl_summary)
        head.addLayout(title_col, 1)

        self.btn_open_cfg = QtWidgets.QPushButton("抓拍规则设置")
        self.btn_open_cfg.setObjectName("PillButton")
        self.btn_test_now = QtWidgets.QPushButton("立即抓拍测试")
        self.btn_test_now.setObjectName("PrimaryButton")
        head.addWidget(self.btn_open_cfg)
        head.addWidget(self.btn_test_now)
        cl.addLayout(head)

        flt_row = QtWidgets.QHBoxLayout()
        seg_box = QtWidgets.QFrame()
        seg_box.setObjectName("SegBox")
        sbl = QtWidgets.QHBoxLayout(seg_box)
        sbl.setContentsMargins(3, 3, 3, 3)
        sbl.setSpacing(2)
        self._filter_btns: Dict[str, QtWidgets.QPushButton] = {}
        for trig, lbl in (
            ("all", "全部"),
            ("idle_resume", "静置恢复"),
            ("unlock_wake", "解锁唤醒"),
            ("usb_plug", "外设接入"),
            ("pin_fuse", "密码熔断"),
            ("manual_test", "手动测试"),
        ):
            b = QtWidgets.QPushButton(lbl)
            b.setObjectName("SegButton")
            b.setProperty("active", "true" if trig == self._filter else "false")
            b.clicked.connect(lambda _=False, t=trig: self._set_filter(t))
            self._filter_btns[trig] = b
            sbl.addWidget(b)
        self.lbl_count = QtWidgets.QLabel("0 项抓拍")
        self.lbl_count.setObjectName("MonoLabel")
        flt_row.addWidget(seg_box)
        flt_row.addStretch(1)
        flt_row.addWidget(self.lbl_count)
        cl.addLayout(flt_row)

        self.grid_host = QtWidgets.QWidget()
        self.grid_layout = QtWidgets.QGridLayout(self.grid_host)
        self.grid_layout.setContentsMargins(0, 0, 0, 0)
        self.grid_layout.setSpacing(16)
        cl.addWidget(self.grid_host)
        cl.addStretch(1)

        self.scroll.setWidget(content)
        outer.addWidget(self.scroll)

        self.btn_open_cfg.clicked.connect(self.openSettingsRequested.emit)
        self.btn_test_now.clicked.connect(self._on_test_capture)

    def resizeEvent(self, event: QtGui.QResizeEvent) -> None:
        super().resizeEvent(event)
        new_cols = max(1, min(4, (self.width() - 52) // 285))
        if new_cols != self._cols:
            self._cols = new_cols
            self._render_grid()
        else:
            self._schedule_visible_thumbs()

    def set_theme_colors(self, colors: Dict[str, str]) -> None:
        self._colors = colors

    def set_priv_key(self, priv_raw: Optional[bytes]) -> None:
        self._priv_raw = priv_raw
        if priv_raw is None:
            self.clear_cache()

    def clear_cache(self) -> None:
        self._render_gen += 1
        self._pending_thumbs.clear()
        self._queued_rels.clear()
        self._thumb_cache.clear()
        self._clear_grid_widgets()

    def clear_data(self) -> None:
        self._photos = []
        self.clear_cache()
        self.lbl_count.setText("0 项抓拍")

    def update_settings_summary(self, cfg: Dict[str, Any]) -> None:
        if not cfg:
            return
        if cfg.get("enabled", True):
            self.lbl_summary.setText(
                f"已启用：静置满 {cfg.get('idle_threshold_min', 10)} 分钟恢复操作触发 · "
                f"冷却 {cfg.get('cooldown_sec', 180)} 秒 · 锁屏满 {cfg.get('lock_min_sec', 180)} 秒解锁触发"
            )
        else:
            self.lbl_summary.setText("摄像头异常抓拍当前已停用，可在「抓拍规则设置」中开启")

    def set_photos(self, photos: List[Dict[str, Any]]) -> None:
        self._photos = photos or []
        self._render_grid()

    def _set_filter(self, trig: str) -> None:
        self._filter = trig
        for t, b in self._filter_btns.items():
            b.setProperty("active", "true" if t == trig else "false")
            b.style().unpolish(b)
            b.style().polish(b)
        self._render_grid()

    def _clear_grid_widgets(self) -> None:
        while self.grid_layout.count():
            item = self.grid_layout.takeAt(0)
            w = item.widget()
            if w is not None:
                w.deleteLater()

    @staticmethod
    def _is_alive(obj: Optional[QtCore.QObject]) -> bool:
        if obj is None:
            return False
        if shiboken6 is not None:
            return bool(shiboken6.isValid(obj))
        return True

    def _render_grid(self) -> None:
        self._render_gen += 1
        self._pending_thumbs.clear()
        self._queued_rels.clear()
        self._clear_grid_widgets()

        items = [p for p in self._photos if self._filter == "all" or p.get("trigger") == self._filter]
        self.lbl_count.setText(f"{len(items)} 项抓拍")
        if not items:
            empty = QtWidgets.QFrame()
            empty.setObjectName("AppleCard")
            el = QtWidgets.QVBoxLayout(empty)
            el.setContentsMargins(24, 38, 24, 38)
            lbl = QtWidgets.QLabel("当前筛选条件下暂无抓拍记录，可点击右上角「立即抓拍测试」验证效果")
            lbl.setObjectName("MutedLabel")
            lbl.setAlignment(QtCore.Qt.AlignmentFlag.AlignCenter)
            el.addWidget(lbl)
            self.grid_layout.addWidget(empty, 0, 0, 1, max(1, self._cols))
            return

        cols = max(1, self._cols)
        for idx, p in enumerate(items):
            r = idx // cols
            c = idx % cols
            card = self._build_photo_card(p)
            self.grid_layout.addWidget(card, r, c)

        QtCore.QTimer.singleShot(0, self._schedule_visible_thumbs)

    def _build_photo_card(self, p: Dict[str, Any]) -> QtWidgets.QFrame:
        card = QtWidgets.QFrame()
        card.setObjectName("PhotoCard")
        card.setMinimumWidth(250)
        vl = QtWidgets.QVBoxLayout(card)
        vl.setContentsMargins(0, 0, 0, 0)
        vl.setSpacing(0)

        rel = str(p.get("rel_path") or "")
        trig = str(p.get("trigger") or "")
        tlbl = CAM_TRIG_LABELS.get(trig, trig)
        badge_bg = CAM_TRIG_BADGE_COLORS.get(trig, "rgba(28, 28, 30, 196)")

        thumb = _ThumbLabel()
        thumb_lay = QtWidgets.QVBoxLayout(thumb)
        thumb_lay.setContentsMargins(10, 10, 10, 10)
        badge = QtWidgets.QLabel(tlbl)
        badge.setStyleSheet(
            f"background-color: {badge_bg}; color: #FFFFFF; font-size: 11px; font-weight: 600;"
            "padding: 3px 9px; border-radius: 10px; border: 1px solid rgba(255,255,255,40);"
        )
        thumb_lay.addWidget(badge, 0, QtCore.Qt.AlignmentFlag.AlignLeft | QtCore.Qt.AlignmentFlag.AlignTop)
        thumb_lay.addStretch(1)
        thumb.clicked.connect(lambda r_path=rel: self._zoom_photo(r_path))
        vl.addWidget(thumb)

        body = QtWidgets.QWidget()
        bl = QtWidgets.QVBoxLayout(body)
        bl.setContentsMargins(14, 11, 14, 13)
        bl.setSpacing(6)

        meta_row = QtWidgets.QHBoxLayout()
        ts_lbl = QtWidgets.QLabel(format_datetime(float(p.get("ts", 0.0))))
        ts_lbl.setObjectName("MonoLabel")
        ts_lbl.setStyleSheet("font-size: 11.5px;")
        kb = max(1, int(round(float(p.get("size_bytes", 0)) / 1024.0)))
        kb_lbl = QtWidgets.QLabel(f"{kb} KB")
        kb_lbl.setObjectName("MonoLabel")
        kb_lbl.setStyleSheet("font-size: 11.5px;")
        meta_row.addWidget(ts_lbl)
        meta_row.addStretch(1)
        meta_row.addWidget(kb_lbl)
        bl.addLayout(meta_row)

        sum_lbl = QtWidgets.QLabel(str(p.get("summary") or ""))
        sum_lbl.setWordWrap(True)
        sum_lbl.setStyleSheet("font-size: 13px; font-weight: 500;")
        bl.addWidget(sum_lbl)

        act_row = QtWidgets.QHBoxLayout()
        act_row.setContentsMargins(0, 4, 0, 0)
        btn_jump = QtWidgets.QPushButton("定位至该时刻画面")
        btn_jump.setObjectName("PillButton")
        btn_jump.clicked.connect(
            lambda _=False, d=str(p.get("day") or ""), t=float(p.get("ts", 0.0)): self.jumpToTimestamp.emit(d, t)
        )
        btn_del = QtWidgets.QPushButton("删除")
        btn_del.setObjectName("SoftDangerButton")
        btn_del.clicked.connect(lambda _=False, pid=int(p["id"]): self._delete_photo(pid))
        act_row.addWidget(btn_jump)
        act_row.addStretch(1)
        act_row.addWidget(btn_del)
        bl.addLayout(act_row)

        vl.addWidget(body)

        cached = self._thumb_cache.get(rel)
        if cached is not None:
            self._thumb_cache.move_to_end(rel)
            self._apply_thumb(thumb, cached)
        elif self._priv_raw is not None:
            self._pending_thumbs.append((card, thumb, rel))

        return card

    def _schedule_visible_thumbs(self) -> None:
        if self._priv_raw is None or not self._pending_thumbs:
            return
        vp = self.scroll.viewport()
        vp_rect = QtCore.QRect(0, -260, max(300, vp.width()), max(400, vp.height()) + 520)

        # Pick cards intersecting expanded viewport first (lazy viewport decoding!)
        ready_indices: List[int] = []
        for idx, (card, thumb, rel) in enumerate(self._pending_thumbs):
            if not self._is_alive(card) or not self._is_alive(thumb):
                continue
            if rel in self._queued_rels:
                continue
            pos = card.mapTo(vp, QtCore.QPoint(0, 0))
            card_rect = QtCore.QRect(pos, card.size())
            if card_rect.intersects(vp_rect) or idx < 8:
                ready_indices.append(idx)

        gen = self._render_gen
        cam_root = get_data_paths()["camera_dir"].resolve()
        priv = self._priv_raw

        for idx in ready_indices:
            if self._thumb_in_flight >= _MAX_CONCURRENT_THUMBS:
                break
            card, thumb, rel = self._pending_thumbs[idx]
            if rel in self._queued_rels or not self._is_alive(thumb):
                continue
            self._queued_rels.add(rel)
            self._thumb_in_flight += 1
            thumb.setText("正在解密...")
            thumb_ref = weakref.ref(thumb)

            def _decode_thumb(r_rel=rel):
                target = (cam_root / r_rel).resolve()
                target.relative_to(cam_root)
                if not target.is_file():
                    return None
                blob = target.read_bytes()
                jpg_bytes = decrypt_frame_bytes(blob, priv) if target.suffix.lower() == ".jenc" else blob
                img = QtGui.QImage.fromData(jpg_bytes, "JPG")
                if img.isNull():
                    img = QtGui.QImage.fromData(jpg_bytes)
                if img.isNull():
                    return None
                return img.scaled(
                    420,
                    236,
                    QtCore.Qt.AspectRatioMode.KeepAspectRatioByExpanding,
                    QtCore.Qt.TransformationMode.SmoothTransformation,
                )

            def _after(r_rel=rel):
                self._thumb_in_flight = max(0, self._thumb_in_flight - 1)
                self._pending_thumbs = [item for item in self._pending_thumbs if item[2] != r_rel]
                self._queued_rels.discard(r_rel)
                if gen == self._render_gen:
                    self._schedule_visible_thumbs()

            def _done(img: Optional[QtGui.QImage], ref=thumb_ref, r_rel=rel):
                lbl = ref()
                if gen == self._render_gen and self._priv_raw is not None and self._is_alive(lbl):
                    try:
                        if img is None or img.isNull():
                            lbl.setText("无法解密图像")
                        else:
                            pm = QtGui.QPixmap.fromImage(img)
                            self._thumb_cache[r_rel] = pm
                            while len(self._thumb_cache) > 64:
                                self._thumb_cache.popitem(last=False)
                            self._apply_thumb(lbl, pm)
                    except RuntimeError:
                        pass
                _after(r_rel)

            def _err(_msg: str, ref=thumb_ref, r_rel=rel):
                lbl = ref()
                if gen == self._render_gen and self._is_alive(lbl):
                    try:
                        lbl.setText("解密失败")
                    except RuntimeError:
                        pass
                _after(r_rel)

            run_in_worker(_decode_thumb, _done, _err)

    @staticmethod
    def _apply_thumb(lbl: _ThumbLabel, pm: QtGui.QPixmap) -> None:
        scaled = pm.scaled(
            320,
            168,
            QtCore.Qt.AspectRatioMode.KeepAspectRatio,
            QtCore.Qt.TransformationMode.SmoothTransformation,
        )
        lbl.setPixmap(scaled)

    def _zoom_photo(self, rel: str) -> None:
        priv = self._priv_raw
        if priv is None:
            return
        gen = self._render_gen
        cam_root = get_data_paths()["camera_dir"].resolve()

        def _work():
            target = (cam_root / rel).resolve()
            target.relative_to(cam_root)
            blob = target.read_bytes()
            jpg = decrypt_frame_bytes(blob, priv) if target.suffix.lower() == ".jenc" else blob
            img = QtGui.QImage.fromData(jpg, "JPG")
            return img if not img.isNull() else QtGui.QImage.fromData(jpg)

        def _done(img: Optional[QtGui.QImage]):
            if gen != self._render_gen or self._priv_raw is None:
                return
            if img is not None and not img.isNull():
                self.zoomRequested.emit(QtGui.QPixmap.fromImage(img))

        run_in_worker(_work, _done, parent=self)

    def _delete_photo(self, photo_id: int) -> None:
        reply = QtWidgets.QMessageBox.question(
            self,
            "删除抓拍记录",
            "确认永久删除此条加密抓拍记录？",
            QtWidgets.QMessageBox.StandardButton.Yes | QtWidgets.QMessageBox.StandardButton.No,
        )
        if reply != QtWidgets.QMessageBox.StandardButton.Yes:
            return

        def _work():
            paths = get_data_paths()
            db = AuditDB(paths["db_path"])
            try:
                # R14 FIX: verify disk file removal BEFORE deleting DB row
                return db.delete_camera_photo_safe(photo_id, paths["camera_dir"])
            finally:
                db.close()

        def _done(res: Tuple[bool, str]):
            ok, msg = res
            if ok:
                self._photos = [p for p in self._photos if int(p["id"]) != photo_id]
                self._render_grid()
                self.dataChanged.emit()
            else:
                QtWidgets.QMessageBox.warning(
                    self,
                    "删除未完成",
                    f"未能删除照片文件，原记录已保留以便稍后重试。\n详情：{msg}",
                )

        def _err(err_txt: str):
            QtWidgets.QMessageBox.warning(self, "删除失败", err_txt.splitlines()[0])

        run_in_worker(_work, _done, _err, parent=self)

    def _on_test_capture(self) -> None:
        self.btn_test_now.setEnabled(False)
        self.btn_test_now.setText("正在抓拍...")

        def _work():
            resp = pipe_call({"cmd": "camera_test"}, timeout=10.0)
            if isinstance(resp, dict) and "ok" in resp:
                return resp
            from camera_audit import CameraAuditManager
            db = AuditDB(get_data_paths()["db_path"])
            try:
                ok, msg, info = CameraAuditManager(db).capture_sync("manual_test", "手动测试抓拍", manual=True)
                return {"ok": ok, "message": msg, "photo": info}
            finally:
                db.close()

        def _done(res: Dict[str, Any]):
            self.btn_test_now.setEnabled(True)
            self.btn_test_now.setText("立即抓拍测试")
            if res.get("ok"):
                self.dataChanged.emit()
            else:
                QtWidgets.QMessageBox.warning(self, "抓拍测试失败", str(res.get("message") or res.get("error") or "抓拍失败"))

        def _err(err_txt: str):
            self.btn_test_now.setEnabled(True)
            self.btn_test_now.setText("立即抓拍测试")
            QtWidgets.QMessageBox.warning(self, "抓拍测试失败", err_txt.splitlines()[0])

        run_in_worker(_work, _done, _err, parent=self)
