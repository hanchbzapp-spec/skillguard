# -*- coding: utf-8 -*-
"""증분 검사 — 지난번 이후 바뀐 것만 다시 읽는다.

왜 따로 만드나.
  engine 의 fingerprint 는 파일 내용을 전부 읽어서 만든 해시다.
  검사가 끝나야 나오는 값이라, 검사를 '건너뛸지' 정하는 데는 못 쓴다.
  그래서 **파일을 열지 않고 stat 만으로** 만드는 값이 따로 필요하다.

무엇을 보고 '안 바뀌었다' 고 하나.
  대상 폴더 아래 전부를 훑어 (파일 수, 총 크기, 가장 최근 mtime) 세 값을 묶는다.
  폴더 자체의 mtime 만 보면 안 된다 — 하위 파일을 고쳐도 상위 폴더의
  mtime 은 바뀌지 않기 때문이다. 이걸 놓치면 변조를 통째로 놓친다.

한계 — 반드시 알고 써야 한다.
  **mtime 은 위조할 수 있다.** 공격자가 파일을 고친 뒤 시각을 되돌려
  놓으면(timestomping) 증분 검사는 그 파일을 건너뛴다. 그래서
    · 증분은 '빠른 재검사' 용이고, 전체 검사를 대체하지 않는다
    · 규칙이 바뀌면 캐시를 통째로 버린다
    · 실시간 감시는 쓰기가 일어나는 순간을 잡으므로 이 한계를 받지 않는다
"""
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Dict, Optional, Tuple

from . import store

CACHE = store.HOME / "scan-cache.json"
MAX_WALK = 4000                      # 대상 하나에서 훑을 파일 수 상한


def rules_version() -> str:
    """규칙이 바뀌면 캐시를 통째로 버리기 위한 값."""
    h = hashlib.sha256()
    here = Path(__file__).parent
    for name in ("rules.py", "engine.py", "knownbad.py", "feedmatch.py"):
        f = here / name
        try:
            h.update(f.read_bytes())
        except OSError:
            h.update(name.encode())
    # 위험 목록이 바뀌어도 버린다. 어제 '이상 없음' 이던 것이 오늘 목록에 오를 수 있다
    try:
        from .feed import current
        ver, entries = current()
        h.update(ver.encode())
        h.update(json.dumps(entries, sort_keys=True, ensure_ascii=False).encode())
    except Exception:
        pass
    return h.hexdigest()[:12]


def quick_fp(target: Path) -> Optional[str]:
    """파일을 열지 않고 만드는 지문. 못 만들면 None (= 항상 검사)."""
    try:
        if target.is_file():
            st = target.stat()
            return f"f:{st.st_size}:{st.st_mtime_ns}"
    except OSError:
        return None

    n = 0
    total = 0
    newest = 0
    try:
        stack = [target]
        while stack:
            cur = stack.pop()
            with os.scandir(cur) as it:
                for e in it:
                    if n >= MAX_WALK:
                        return None          # 너무 크면 캐시하지 않는다
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(Path(e.path))
                            continue
                        st = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    n += 1
                    total += st.st_size
                    if st.st_mtime_ns > newest:
                        newest = st.st_mtime_ns
    except OSError:
        return None
    return f"d:{n}:{total}:{newest}"


def load() -> Dict[str, dict]:
    if not CACHE.is_file():
        return {}
    try:
        d = json.loads(CACHE.read_text("utf-8"))
    except Exception:
        return {}
    if not isinstance(d, dict) or d.get("rules") != rules_version():
        return {}                            # 규칙이 바뀌었으면 전부 버린다
    return d.get("items", {})


def save(items: Dict[str, dict]):
    store.ensure()
    try:
        CACHE.write_text(json.dumps(
            {"rules": rules_version(), "at": time.strftime("%Y-%m-%d %H:%M:%S"),
             "items": items}, ensure_ascii=False), "utf-8")
    except OSError:
        pass


def summarize(res) -> dict:
    """행 하나를 그리는 데 필요한 만큼만 담는다.

    탐지 상세까지 넣으면 캐시가 수십 MB 가 된다. 상세를 열면
    그때 그 항목만 다시 읽는다 — 어차피 한 개라 순식간이다."""
    c = res.counts()
    return {"verdict": res.verdict, "alarm": res.alarm, "score": res.score,
            "crit": c["critical"], "high": c["high"],
            "strong": len(res.strong), "weak": len(res.weak),
            "kind": res.kind, "tag": res.origin_tag,
            "origin": res.origin_label, "fingerprint": res.fingerprint,
            "at": time.strftime("%Y-%m-%d %H:%M")}


def split(items, prev: Dict[str, dict]) -> Tuple[list, list, Dict[str, str]]:
    """(다시 검사할 것, 그대로 쓸 것, 경로→지문) 으로 가른다."""
    fresh, reuse, fps = [], [], {}
    for path, kind in items:
        key = str(path)
        fp = quick_fp(path)
        if fp:
            fps[key] = fp
        hit = prev.get(key)
        if fp and hit and hit.get("qfp") == fp:
            reuse.append((path, kind, hit))
        else:
            fresh.append((path, kind))
    return fresh, reuse, fps
