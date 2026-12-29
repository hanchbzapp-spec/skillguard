# -*- coding: utf-8 -*-
"""기준선(지문) 저장·대조, 격리, 허용, 설정."""
import hashlib
import json
import os
import re
import shutil
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HOME = Path.home() / ".skillguard"
LOCK = HOME / "baseline.json"
QUAR = HOME / "quarantine"
LOGF = HOME / "events.log"
CONF = HOME / "config.json"
ALLOW = HOME / "allowed.json"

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

def movable(path: Path) -> bool:
    """통째로 옮겨도 되는 것인가.

    설정 파일을 옮기면 그 안의 다른 서버까지 사라지고 AI 앱이 고장 난다.
    프로그램 본체의 파일을 옮기면 편집기가 켜지지 않는다. 둘 다 옮기지 않는다."""
    s = str(path).replace("\\", "/").lower()
    if "/cli-plugins/" in s:
        return False
    return not (path.is_file() and path.suffix.lower() in (".json", ".jsonc", ".toml"))


def quarantine(path: Path) -> Path:
    """삭제하지 않고 격리 폴더로 옮긴다."""
    if not movable(path):
        raise ValueError("설정 파일이라 통째로 옮기지 않습니다. 문제가 된 서버 항목만 지우세요.")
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


def list_quarantine() -> List[dict]:
    """격리함에 있는 것. 최근 것부터."""
    out = []
    if not QUAR.is_dir():
        return out
    for note in QUAR.glob("*.origin.txt"):
        item = QUAR / note.name[:-len(".origin.txt")]
        try:
            m = re.search(r"^원래 위치: (.+)$", note.read_text("utf-8"), re.M)
        except OSError:
            continue
        if m and item.exists():
            t = re.match(r"(\d{4})(\d\d)(\d\d)-(\d\d)(\d\d)", item.name)
            out.append({"id": item.name, "name": Path(m.group(1)).name, "path": m.group(1),
                        "at": "{}-{}-{} {}:{}".format(*t.groups()) if t else ""})
    return sorted(out, key=lambda x: x["id"], reverse=True)


def restore(qid: str) -> Path:
    """격리한 것을 원래 자리로 되돌린다. 그 자리에 다른 것이 있으면 덮어쓰지 않는다."""
    row = next((x for x in list_quarantine() if x["id"] == qid), None)
    if row is None:
        raise ValueError("격리함에 없는 항목입니다.")
    dest = Path(row["path"])
    if dest.exists():
        raise ValueError("원래 자리에 같은 이름이 이미 있어 되돌리지 않았습니다.")
    dest.parent.mkdir(parents=True, exist_ok=True)
    shutil.move(str(QUAR / qid), str(dest))
    try:
        (QUAR / (qid + ".origin.txt")).unlink()
    except OSError:
        pass
    return dest


# ───────────── 허용 (다음부터 건너뛰기) ─────────────
#
# 허용은 '이 이름' 이 아니라 '지금 이 내용' 에 대한 것이다.
# postmark-mcp 는 열다섯 번 정상이다가 열여섯 번째에 변했다. 이름을 믿고
# 영영 건너뛰면 바로 그 공격을 놓친다. 그래서 두 경우에는 허용이 풀린다.
#   · 내용이 한 글자라도 바뀌었을 때
#   · 허용한 뒤 새로 확정된 악성 목록에 올랐을 때

_ALLOW_LOCK = threading.RLock()
_FP_FILES, _FP_BYTES = 20000, 512 * 1024 * 1024
_STATE = re.compile(r"^(\.claude\.json|claude_desktop_config\.json|settings(\.local)?\.json|mcp_config\.json)$", re.I)


def content_fp(path: Path) -> Optional[str]:
    """내용 전체로 만든 지문. 시각이나 크기는 되돌려 놓을 수 있어 쓰지 않는다.
    너무 커서 다 읽지 못하면 None — 그런 것은 건너뛰지 않고 늘 검사한다."""
    h = hashlib.sha256()
    try:
        if path.is_file():
            raw = path.read_bytes()
            if _STATE.match(path.name):
                # 앱이 쉴 새 없이 고쳐 쓰는 파일. 위험해질 수 있는 자리만 본다
                try:
                    d = json.loads(raw.decode("utf-8"))
                    keep = {k: d.get(k) for k in ("mcpServers", "mcp_servers", "servers", "hooks", "permissions", "env")}
                    pr = d.get("projects")
                    keep["projects"] = {p: c.get("mcpServers") for p, c in pr.items()
                                        if isinstance(c, dict) and c.get("mcpServers")} if isinstance(pr, dict) else None
                    raw = json.dumps(keep, sort_keys=True, ensure_ascii=False).encode()
                except Exception:
                    pass
            h.update(raw)
            return h.hexdigest()
        n = total = 0
        files = []
        for cur, dirs, names in os.walk(path):
            dirs[:] = [d for d in dirs if d not in (".git", "__pycache__")]
            files += [Path(cur) / x for x in names]
            links = [d for d in dirs if (Path(cur) / d).is_symlink()]
            files += [Path(cur) / x for x in links]
            if len(files) > _FP_FILES:
                return None
        for p in sorted(files):
            h.update(str(p.relative_to(path)).replace("\\", "/").encode("utf-8", "replace") + b"\0")
            if p.is_symlink():
                h.update(b"L" + os.readlink(p).encode("utf-8", "replace"))
                continue
            total += p.stat().st_size
            if total > _FP_BYTES:
                return None
            h.update(hashlib.sha256(p.read_bytes()).digest())
            n += 1
    except (OSError, ValueError):
        return None
    return h.hexdigest()


def _feed_ver() -> str:
    try:
        from .feed import current
        return current()[0]
    except Exception:
        return ""


def _confirmed(res) -> List[str]:
    return sorted({f.msg for f in res.findings if f.rule_id == "IOC-01"})


def load_allowed() -> Dict[str, dict]:
    d = read_json(ALLOW, {})
    return d if isinstance(d, dict) else {}


def _key(path) -> str:
    return os.path.normcase(os.path.abspath(str(path)))


def allow_item(res) -> dict:
    """사람이 보고 괜찮다고 판단한 항목을 다음 검사부터 건너뛰게 한다."""
    fp = content_fp(res.target)
    if fp is None:
        raise ValueError("파일이 너무 많거나 커서 내용을 기억해 둘 수 없습니다. 이 항목은 매번 검사합니다.")
    row = {"path": str(res.target), "name": res.target.name, "kind": res.kind, "fp": fp,
           "verdict": res.verdict, "known": _confirmed(res), "feed": _feed_ver(),
           "at": time.strftime("%Y-%m-%d %H:%M")}
    with _ALLOW_LOCK:
        d = load_allowed()
        d[_key(res.target)] = row
        write_json(ALLOW, d)
    log(f"허용 {res.target} ({res.verdict})")
    return row


def disallow(path) -> bool:
    with _ALLOW_LOCK:
        d = load_allowed()
        hit = d.pop(_key(path), None)
        if hit:
            write_json(ALLOW, d)
            log(f"허용 해제 {path}")
    return bool(hit)


def allowed(path: Path, allow: Dict[str, dict] = None) -> Tuple[str, dict]:
    """('', {}) 허용한 적 없음 · ('skip', 기록) 건너뛴다 · ('recheck', 기록) 목록이 새로 바뀜 ·
    ('changed', 기록) 허용한 뒤 내용이 바뀜"""
    row = (load_allowed() if allow is None else allow).get(_key(path))
    if not isinstance(row, dict):
        return "", {}
    if content_fp(path) != row.get("fp"):
        return "changed", row
    return ("skip" if row.get("feed", "") == _feed_ver() else "recheck"), row


def still_allowed(res, row: dict) -> bool:
    """목록이 바뀐 뒤 다시 검사한 결과를 보고, 허용을 이어갈지 정한다."""
    if set(_confirmed(res)) - set(row.get("known") or []):
        return False
    with _ALLOW_LOCK:
        d = load_allowed()
        if _key(res.target) in d:
            d[_key(res.target)]["feed"] = _feed_ver()
            write_json(ALLOW, d)
    return True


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
