# -*- coding: utf-8 -*-
"""기준선(지문) 저장·대조, 격리, 설정."""
import json
import shutil
import time
from pathlib import Path
from typing import Dict, List, Tuple

HOME = Path.home() / ".skillguard"
LOCK = HOME / "baseline.json"
QUAR = HOME / "quarantine"
LOGF = HOME / "events.log"
CONF = HOME / "config.json"

DEFAULT_CONF = {
    "watch_interval_sec": 5,
    "notify_min_severity": "high",
    "auto_quarantine": False,
    "project_roots": [],
    # 위험 정보를 받아올 주소. 비워 두면 확인하지 않는다.
    # 배포하는 쪽에서 정한다 — skillguard --feed-url https://... 또는 설정 파일.
    # 데이터만 받는다. 프로그램 코드는 절대 자동으로 받지 않는다.
    "feed_url": "https://skillguard.hallyu.workers.dev",
    # 업데이트를 확인할 때 프로그램 버전을 같이 보낼지. 끄면 아무 표시도 안 간다.
    "telemetry": True,
    # 돌고 있는 PC 수를 세기 위한 설치 식별자. 끄면 버전만 가고 사람 수는 안 세어진다.
    "telemetry_id": True,
    "share_endpoint": "",        # 비워 두면 전송하지 않는다
    "share_auto": False,         # 기본: 자동 전송 안 함
    "share_folder": "",          # 제보 파일을 떨굴 공유 폴더
    "allow": {"my_paths": [], "domains": [], "ignore_rules": []},
}


def ensure():
    HOME.mkdir(parents=True, exist_ok=True)
    QUAR.mkdir(parents=True, exist_ok=True)


def read_json(p: Path, default):
    try:
        return json.loads(p.read_text("utf-8"))
    except Exception:
        return default


def write_json(p: Path, data):
    ensure()
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(data, ensure_ascii=False, indent=2), "utf-8")
    tmp.replace(p)


def load_conf() -> dict:
    c = read_json(CONF, {})
    merged = dict(DEFAULT_CONF)
    merged.update(c or {})
    allow = dict(DEFAULT_CONF["allow"])
    allow.update(merged.get("allow") or {})
    merged["allow"] = allow
    return merged


def save_conf(c: dict):
    write_json(CONF, c)


# ───────────── 기준선 ─────────────

def load_baseline() -> Dict[str, dict]:
    return read_json(LOCK, {}) or {}


def save_baseline(entries: Dict[str, dict]):
    write_json(LOCK, entries)


def approve(results) -> int:
    """현재 상태를 '승인된 상태'로 저장."""
    base = load_baseline()
    for r in results:
        base[str(r.target)] = {
            "fingerprint": r.fingerprint,
            "kind": r.kind,
            "verdict": r.verdict,
            "approved_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        }
    save_baseline(base)
    return len(results)


def diff(results) -> List[Tuple[str, str]]:
    """승인 이후 바뀐 항목. (경로, 상태) 상태: 신규 | 변조"""
    base = load_baseline()
    out = []
    for r in results:
        key = str(r.target)
        prev = base.get(key)
        if prev is None:
            out.append((key, "신규"))
        elif prev.get("fingerprint") != r.fingerprint:
            out.append((key, "변조"))
    return out


# ───────────── 격리 ─────────────

def quarantine(path: Path) -> Path:
    """삭제하지 않고 격리 폴더로 옮긴다."""
    ensure()
    stamp = time.strftime("%Y%m%d-%H%M%S")
    dest = QUAR / f"{stamp}_{path.name}"
    n = 1
    while dest.exists():
        dest = QUAR / f"{stamp}_{n}_{path.name}"
        n += 1
    shutil.move(str(path), str(dest))
    (dest.parent / (dest.name + ".origin.txt")).write_text(
        f"원래 위치: {path}\n격리 시각: {stamp}\n", "utf-8")
    return dest


# ───────────── 로그 ─────────────

def log(line: str):
    ensure()
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    try:
        with LOGF.open("a", encoding="utf-8") as fh:
            fh.write(f"[{stamp}] {line}\n")
    except OSError:
        pass


def tail(n: int = 200) -> List[str]:
    try:
        return LOGF.read_text("utf-8").splitlines()[-n:]
    except Exception:
        return []
