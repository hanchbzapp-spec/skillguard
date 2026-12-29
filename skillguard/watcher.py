# -*- coding: utf-8 -*-
"""실시간 감시 — 표준 라이브러리만 사용(폴링). 추가 설치 불필요.

감시 범위는 AI 확장 경로로만 한정한다. 문서·메일·브라우저는 보지 않는다.
"""
import threading
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple

from . import store, targets
from .engine import Result, scan_path
from .rules import SEV_ORDER

SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv"}
MAX_WATCH_FILES = 20000


def _snapshot(roots: List[Path]) -> Dict[str, Tuple[float, int]]:
    """감시 대상의 (경로 → mtime, size)."""
    snap: Dict[str, Tuple[float, int]] = {}
    count = 0
    for root in roots:
        try:
            if root.is_file():
                st = root.stat()
                snap[str(root)] = (st.st_mtime, st.st_size)
                count += 1
                continue
            for p in root.rglob("*"):
                if count >= MAX_WATCH_FILES:
                    return snap
                try:
                    if any(part in SKIP_DIRS for part in p.relative_to(root).parts):
                        continue
                    if not p.is_file():
                        continue
                    st = p.stat()
                except (OSError, ValueError):
                    continue
                snap[str(p)] = (st.st_mtime, st.st_size)
                count += 1
        except OSError:
            continue
    return snap


def _owning_target(changed: Path, roots: List[Path]) -> Tuple[Path, str]:
    """바뀐 파일이 속한 '검사 단위'(스킬 폴더 / 설정 파일)를 찾는다."""
    for root in roots:
        try:
            if root.is_file() and root == changed:
                return root, "mcp-config"
            if root.is_dir() and changed.is_relative_to(root):
                rel = changed.relative_to(root)
                if rel.parts:
                    return root / rel.parts[0], "skill"
                return root, "skill"
        except (ValueError, OSError):
            continue
    return changed, "unknown"


class Watcher:
    """백그라운드 스레드로 도는 실시간 감시기."""

    def __init__(self, on_event: Optional[Callable[[str, str], None]] = None,
                 on_alert: Optional[Callable[[Result, str], None]] = None):
        self.on_event = on_event or (lambda level, msg: None)
        self.on_alert = on_alert or (lambda res, why: None)
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._snap: Dict[str, Tuple[float, int]] = {}
        self.roots: List[Path] = []
        self.scans = 0
        self.alerts = 0
        self.started_at: Optional[float] = None

    # ── 제어 ──
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self.roots = targets.watch_roots(store.load_conf())
        self._snap = _snapshot(self.roots)
        self.started_at = time.time()
        self._thread = threading.Thread(target=self._loop, daemon=True, name="skillguard-watch")
        self._thread.start()
        msg = f"실시간 감시 시작 — 감시 경로 {len(self.roots)}곳, 파일 {len(self._snap)}개"
        store.log(msg)
        self.on_event("info", msg)

    def stop(self):
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=3)
        self._thread = None
        store.log("실시간 감시 중지")
        self.on_event("info", "실시간 감시 중지")

    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    # ── 루프 ──
    def _loop(self):
        conf = store.load_conf()
        interval = max(2, int(conf.get("watch_interval_sec", 5)))
        while not self._stop.is_set():
            self._stop.wait(interval)
            if self._stop.is_set():
                break
            try:
                self._tick(conf)
            except Exception as exc:              # 감시는 절대 죽지 않는다
                store.log(f"감시 오류: {exc!r}")

    def _tick(self, conf: dict):
        # 새 설치가 생기면 루트도 늘어난다
        roots = targets.watch_roots(conf)
        if {str(r) for r in roots} != {str(r) for r in self.roots}:
            self.roots = roots
        new = _snapshot(self.roots)
        changed: List[Tuple[str, str]] = []
        for path, meta in new.items():
            old = self._snap.get(path)
            if old is None:
                changed.append((path, "추가"))
            elif old != meta:
                changed.append((path, "변경"))
        for path in self._snap:
            if path not in new:
                changed.append((path, "삭제"))
        self._snap = new
        if not changed:
            return

        # 검사 단위로 묶는다 (한 스킬에서 파일 10개가 바뀌어도 1회만 검사)
        units: Dict[str, Tuple[Path, str, List[str]]] = {}
        for path, how in changed:
            if how == "삭제":
                self.on_event("info", f"삭제됨 — {path}")
                store.log(f"삭제 {path}")
                continue
            tgt, kind = _owning_target(Path(path), self.roots)
            units.setdefault(str(tgt), (tgt, kind, []))[2].append(f"{how} {Path(path).name}")

        allow = conf.get("allow", {})
        threshold = conf.get("notify_min_severity", "high")
        order = {s: i for i, s in enumerate(SEV_ORDER)}
        for key, (tgt, kind, notes) in units.items():
            if not tgt.exists():
                continue
            how, row = store.allowed(tgt)
            if how == "skip":
                self.on_event("info", f"{tgt.name} — 허용해 둔 항목이라 건너뜀")
                continue
            res = scan_path(tgt, kind, allow)
            if how == "recheck" and store.still_allowed(res, row):
                continue
            self.scans += 1
            detail = ", ".join(notes[:3]) + (f" 외 {len(notes)-3}건" if len(notes) > 3 else "")
            base = store.load_baseline().get(str(tgt))
            tampered = bool(base and base.get("fingerprint") != res.fingerprint)

            if res.findings and order.get(res.worst, 9) <= order.get(threshold, 1):
                self.alerts += 1
                why = f"{res.verdict} — {detail}"
                store.log(f"경고 {tgt} · {res.verdict} · {detail}")
                self.on_event("alert", f"{tgt.name} — {res.verdict} ({detail})")
                self.on_alert(res, why)
                if conf.get("auto_quarantine") and res.verdict == "사용 금지" and store.movable(tgt):
                    try:
                        dest = store.quarantine(tgt)
                        store.log(f"자동 격리 {tgt} → {dest}")
                        self.on_event("alert", f"자동 격리함 — {tgt.name}")
                    except Exception as exc:
                        store.log(f"격리 실패 {tgt}: {exc!r}")
            elif tampered:
                self.alerts += 1
                why = f"승인 이후 내용이 바뀜 — {detail}"
                store.log(f"변조 {tgt} · {detail}")
                self.on_event("alert", f"{tgt.name} — 승인 이후 변조됨 ({detail})")
                self.on_alert(res, why)
            else:
                self.on_event("info", f"{tgt.name} — {detail} · {res.verdict}")
