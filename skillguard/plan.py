# -*- coding: utf-8 -*-
"""검사 경로 계획 — 무엇을 어떤 순서로, 몇 갈래로 걸을지 스스로 정한다.

원칙 하나. **건너뛰지 않는다.**
여기서 하는 일은 세 가지뿐이고, 셋 다 검사 범위를 줄이지 않는다.

  1. 순서 — 수확률이 높은 구역부터 걷는다. 총량은 같고, 결과가 먼저 보인다.
  2. 중복 제거 — 같은 폴더를 두 번 걷지 않는다. 정션·심볼릭 링크 때문에
     생기는 중복과 무한 루프를 (장치, inode)로 막는다. 빼는 게 아니라
     겹치는 걸 한 번만 보는 것이다. 오히려 지금까지 안 보던
     링크 너머를 보게 되므로 범위는 **늘어난다.**
  3. 병렬 — 폴더 읽기는 디스크를 기다리는 일이라 스레드가 효과가 있다.
     몇 개가 최적인지는 디스크마다 다르므로 실측해서 정한다.
"""
import os
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable, List, Optional, Tuple


# ── 구역 ────────────────────────────────────────────────────
# 앞쪽일수록 "AI 관련 파일이 있을 확률"이 높다. 뒤쪽 구역이 앞 구역을
# 포함하더라도 이미 걸은 곳은 다시 걷지 않으므로 총 작업량은 같다.

class Zone:
    __slots__ = ("name", "roots", "why")

    def __init__(self, name: str, roots: List[Path], why: str):
        self.name = name
        self.roots = roots
        self.why = why


def _home() -> Path:
    return Path.home()


def _appdata() -> Path:
    return Path(os.environ.get("APPDATA", _home() / "AppData" / "Roaming"))


def _localappdata() -> Path:
    return Path(os.environ.get("LOCALAPPDATA", _home() / "AppData" / "Local"))


DOC_NAMES = ("Desktop", "바탕 화면", "바탕화면", "Documents", "문서",
             "source", "repos", "Projects", "projects", "dev", "workspace",
             "git", "GitHub", "work", "Downloads", "다운로드", "OneDrive")


def zones(conf: dict = None) -> List[Zone]:
    conf = conf or {}
    h = _home()

    ai = [h / n for n in (".claude", ".cursor", ".codex", ".gemini", ".windsurf",
                          ".vscode", ".vscode-insiders", ".codeium", ".config")]
    ai += [_appdata() / "Claude", _appdata() / "Code", _appdata() / "Cursor"]

    proj = [Path(p) for p in conf.get("project_roots", [])]

    docs = []
    for n in DOC_NAMES:
        docs.append(h / n)
        one = h / "OneDrive"
        if n not in ("OneDrive",):
            docs.append(one / n)

    progs = []
    for env in ("ProgramFiles", "ProgramFiles(x86)", "ProgramData"):
        v = os.environ.get(env)
        if v:
            progs.append(Path(v))
    progs.append(_localappdata())
    if os.name != "nt":
        progs += [Path("/usr/local"), Path("/opt")]

    from .targets import drives
    rest = drives()
    if os.name != "nt":
        rest = [h] + rest

    out = [
        Zone("내 계정 AI 폴더", _live(ai), "스킬·확장이 실제로 설치되는 자리"),
        Zone("등록한 작업 폴더", _live(proj), "프로젝트 지침·MCP 설정이 있는 자리"),
        Zone("문서·바탕화면", _live(docs), "받아서 풀어 둔 것이 쌓이는 자리"),
        Zone("프로그램 폴더", _live(progs), "IDE·도구가 설치되는 자리"),
        Zone("나머지 드라이브 전체", _live(rest), "위에서 못 본 나머지 전부"),
    ]
    return [z for z in out if z.roots]


def _live(paths) -> List[Path]:
    out, seen = [], set()
    for p in paths:
        try:
            if not p.is_dir():
                continue
            k = str(p).lower()
        except OSError:
            continue
        if k not in seen:
            seen.add(k)
            out.append(p)
    return out


# ── 걸어 다니기 ──────────────────────────────────────────────

class Walker:
    """폴더를 걷는다. 같은 폴더는 한 번만.

    병렬이 항상 빠른 것은 아니다. 디스크가 빠르거나 캐시에 올라와
    있으면 스레드 오버헤드가 이득보다 크다. 그래서 **재 보고 정한다.**
    직렬이 빠르면 직렬로 간다. 어느 쪽이든 걷는 폴더는 똑같다.
    """

    PROBE_DIRS = 300          # 한 방식당 이만큼 걸어 보고 비교
    PROBE_SECS = 0.7
    MIN_SAMPLE = 60           # 이보다 적게 재고 결론 내지 않는다

    def __init__(self, on_dir, should_stop=None, workers=None, skip=None):
        self.on_dir = on_dir
        self.should_stop = should_stop or (lambda: False)
        self.skip = skip or set()
        self.seen_paths = set()       # 보통 폴더 — 경로 문자열로 충분
        self.seen_ids = set()         # 링크·정션 너머 — (장치, inode) 로
        self.lock = threading.Lock()
        self.queue = deque()
        self.walked = 0
        self.workers = workers
        self.chosen_workers = 0
        self.probe_note = ""
        self._decided = workers is not None

    # ── 중복 방지 ────────────────────────────────────────────
    def _claim(self, path: Path, linked: bool) -> bool:
        """이미 걸은 곳이면 False.

        열쇠는 **실체의 경로 하나**로 통일한다. 링크일 때만 realpath 로
        실체를 찾는다(보통 폴더까지 그러면 syscall 이 두 배가 된다).
        링크와 보통 폴더가 서로 다른 열쇠를 쓰면 같은 자리를 두 번
        걷게 된다 — 실제로 그런 적이 있어서 이렇게 고쳤다."""
        key = str(path).lower()
        if linked:
            try:
                key = os.path.realpath(path).lower()
            except OSError:
                return False
        with self.lock:
            if key in self.seen_paths:
                return False
            self.seen_paths.add(key)
            return True

    # ── 폴더 하나 ────────────────────────────────────────────
    def _one(self, cur: Path):
        try:
            entries = list(os.scandir(cur))
        except (OSError, PermissionError):
            return []
        subs = []
        for e in entries:
            if e.name.lower() in self.skip:
                continue
            try:
                if not e.is_dir(follow_symlinks=True):
                    continue
                linked = e.is_symlink()
                if not linked and hasattr(e, "is_junction"):
                    linked = e.is_junction()
            except OSError:
                continue
            subs.append((Path(e.path), linked))
        try:
            self.on_dir(cur, entries)
        except Exception:
            pass
        return subs

    # ── 두 방식을 실제로 돌려 보고 고른다 ─────────────────────
    def _probe(self) -> int:
        from concurrent.futures import ThreadPoolExecutor
        rates = {}

        # 1) 직렬 — 큐를 다 비우지 않도록 양쪽에 절반씩 남긴다
        cap = max(self.MIN_SAMPLE, min(self.PROBE_DIRS, len(self.queue)))
        t0, n = time.monotonic(), 0
        while self.queue and n < cap and \
                time.monotonic() - t0 < self.PROBE_SECS and not self.should_stop():
            path, linked = self.queue.popleft()
            if not self._claim(path, linked):
                continue
            self.queue.extend(self._one(path))
            n += 1
        rates[1] = n / max(time.monotonic() - t0, 1e-4)
        self.walked += n
        ser_n = n

        # 2) 병렬 16
        W = 16
        t0, n = time.monotonic(), 0
        with ThreadPoolExecutor(max_workers=W) as ex:
            while self.queue and n < self.PROBE_DIRS and \
                    time.monotonic() - t0 < self.PROBE_SECS and not self.should_stop():
                batch = []
                while self.queue and len(batch) < W:
                    path, linked = self.queue.popleft()
                    if self._claim(path, linked):
                        batch.append(path)
                if not batch:
                    break
                for subs in ex.map(self._one, batch):
                    self.queue.extend(subs)
                n += len(batch)
        rates[W] = n / max(time.monotonic() - t0, 1e-4)
        self.walked += n
        par_n = n

        # 두 쪽 다 충분히 재지 못했으면 판단을 확정하지 않는다.
        # (작은 구역에서 큐가 먼저 바닥나면 병렬이 0곳/초로 나와,
        #  엉뚱하게 "직렬이 빠르다"고 굳어 버린다. 실제로 그랬다.)
        enough = ser_n >= self.MIN_SAMPLE and par_n >= self.MIN_SAMPLE
        if not enough:
            self.probe_note = "구역이 작아 측정 생략 — 다음 구역에서 다시 잰다"
            return 1, False

        # 병렬이 25% 넘게 빨라야 쓴다. 그만 못하면 직렬이 낫다.
        best = W if rates[W] > rates[1] * 1.25 else 1
        self.probe_note = (f"직렬 {rates[1]:,.0f}곳/초 · 병렬 {rates[W]:,.0f}곳/초 "
                           f"→ {'병렬 ' + str(W) + '갈래' if best > 1 else '직렬'}로 진행")
        return best, True

    # ── 본 작업 ──────────────────────────────────────────────
    def run(self, roots, on_progress=None):
        for r in roots:
            self.queue.append((Path(r), True))   # 루트는 링크일 수 있으니 실체 확인
        if not self.queue:
            return

        w = self.workers
        if w is None:
            if self._decided:
                w = self.chosen_workers          # 이미 제대로 쟀으면 다시 안 잰다
            else:
                w, self._decided = self._probe()
        self.chosen_workers = w

        last = [time.monotonic()]

        def report(where=""):
            now = time.monotonic()
            if on_progress and now - last[0] >= 0.25:
                last[0] = now
                on_progress(self.walked, where)

        if w <= 1:
            while self.queue and not self.should_stop():
                path, linked = self.queue.popleft()
                if not self._claim(path, linked):
                    continue
                self.queue.extend(self._one(path))
                self.walked += 1
                report(str(path))
        else:
            from concurrent.futures import ThreadPoolExecutor
            with ThreadPoolExecutor(max_workers=w) as ex:
                while self.queue and not self.should_stop():
                    batch = []
                    while self.queue and len(batch) < w * 2:
                        path, linked = self.queue.popleft()
                        if self._claim(path, linked):
                            batch.append(path)
                    if not batch:
                        continue
                    for subs in ex.map(self._one, batch):
                        self.queue.extend(subs)
                    self.walked += len(batch)
                    report(str(batch[-1]))
        if on_progress:
            on_progress(self.walked, "")
