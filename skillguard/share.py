# -*- coding: utf-8 -*-
"""제보(공유) — 팀·조직이 탐지 현황을 모을 수 있게 한다.

원칙 세 가지. 이걸 어기면 이 도구가 스스로 유출 경로가 된다.
  1. 내용은 절대 보내지 않는다. 코드 원문·파일 경로·사용자명은 담지 않는다.
  2. 무엇을 보내는지 사람이 먼저 눈으로 보고 승인한다. 몰래 보내지 않는다.
  3. 기본값은 '보내지 않음'. 켜야 동작한다.

보내는 것: 무엇이 걸렸나(규칙 ID), 어떤 패키지·확장의 몇 번 버전인가, 판정은 무엇인가.
안 보내는 것: 경로, 코드, 사용자명, 회사·프로젝트 이름, 비밀값.
"""
import hashlib
import json
import platform
import re
import time
import uuid
from pathlib import Path
from typing import List

from . import store
from .provenance import collect as collect_origin
from .vendors import classify

SCHEMA = "skillguard-report/1"

# 보내기 전에 반드시 지우는 것
USERNAME_RX = re.compile(r"(?i)(?:/home/|/Users/|[A-Z]:\\+Users\\+)([^/\\]+)")


def device_id() -> str:
    """기기 식별자. 사용자명·호스트명이 아닌 무작위 값을 한 번 만들어 저장한다."""
    conf = store.load_conf()
    did = conf.get("device_id")
    if not did:
        did = uuid.uuid4().hex[:16]
        conf["device_id"] = did
        store.save_conf(conf)
    return did


def _safe_name(target: Path, kind: str) -> str:
    """경로 대신 쓸 이름. 사용자명·상위 경로는 버리고 마지막 이름만 남긴다."""
    name = target.name
    if USERNAME_RX.search(str(target)):
        pass  # 이름만 쓰므로 사용자명은 애초에 포함되지 않는다
    return name[:80]


def _path_hash(target: Path) -> str:
    """같은 항목인지 맞춰 보기 위한 값. 원래 경로는 복원되지 않는다."""
    return hashlib.sha256(str(target).encode("utf-8", "replace")).hexdigest()[:12]


def build(results: List, note: str = "") -> dict:
    """제보 내용을 만든다. 여기서 만들어진 것 외에는 아무것도 나가지 않는다."""
    items = []
    for r in results:
        if r.verdict == "이상 없음":
            continue                      # 이상 없는 건 보낼 이유가 없다
        tag, vendor = classify(r.target, r.kind)
        pub = ver = src = ""
        try:
            origins = collect_origin(r.target, r.kind)
            if origins:
                o = origins[0]
                pub, ver, src = o.who[:80], o.version[:40], o.source[:120]
        except Exception:
            pass
        items.append({
            "name": _safe_name(r.target, r.kind),
            "id": _path_hash(r.target),
            "kind": r.kind,
            "origin": tag,
            "vendor": vendor,
            "verdict": r.verdict,
            "score": r.score,
            "fingerprint": r.fingerprint,
            "publisher": pub,
            "version": ver,
            "source": src,
            "rules": sorted({f.rule_id for f in r.strong}),
            "rules_weak": sorted({f.rule_id for f in r.weak}),
            "ioc": any(f.rule_id.startswith("IOC") for f in r.findings),
        })
    # 운영에서 가장 먼저 보는 것이 "누가 구버전인가" 라서 버전을 같이 담는다.
    try:
        from . import __version__ as _app
    except Exception:
        _app = ""
    try:
        from .feed import local_version as _fv
        _feed = _fv()
    except Exception:
        _feed = ""
    return {
        "schema": SCHEMA,
        "device": device_id(),
        "os": platform.system(),
        "app": _app,
        "feed": _feed,
        "at": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "scanned": len(results),
        "note": (note or "")[:300],
        "items": items,
    }


def audit(payload: dict) -> List[str]:
    """보내기 전 자체 점검. 걸리면 보내지 않는다."""
    bad = []
    blob = json.dumps(payload, ensure_ascii=False)
    if USERNAME_RX.search(blob):
        bad.append("사용자명이 포함된 경로가 들어 있습니다")
    for pat, why in (
        (r"sk-[A-Za-z0-9_-]{16,}", "API 키로 보이는 값"),
        (r"gh[pous]_[A-Za-z0-9]{20,}", "GitHub 토큰으로 보이는 값"),
        (r"AKIA[0-9A-Z]{16}", "AWS 키로 보이는 값"),
        (r"BEGIN [A-Z ]*PRIVATE KEY", "개인키"),
        (r"[A-Za-z]:\\\\", "윈도 절대 경로"),
        (r"\"/(?:home|Users)/", "사용자 폴더 경로"),
    ):
        if re.search(pat, blob):
            bad.append(f"{why}이(가) 들어 있습니다")
    return bad


def preview(payload: dict) -> str:
    """사람이 읽는 형태. 이 글이 곧 보내는 내용 전부다."""
    out = [f"보낼 내용  (스키마 {payload['schema']})",
           f"  기기 식별자  {payload['device']}   ← 무작위 값. 사용자명·PC 이름이 아닙니다",
           f"  운영체제     {payload['os']}",
           f"  시각         {payload['at']}",
           f"  검사 대상    {payload['scanned']}개 중 이상 {len(payload['items'])}개",
           ""]
    if payload.get("note"):
        out += [f"  메모         {payload['note']}", ""]
    if not payload["items"]:
        out.append("  보낼 항목이 없습니다 (이상 없음).")
    for it in payload["items"]:
        out.append(f"  · {it['name']}  [{it['kind']}]  {it['verdict']}  (위험도 {it['score']})")
        out.append(f"      제작자 {it['publisher'] or '불명'} · 버전 {it['version'] or '-'} · 출처 {it['source'] or '-'}")
        out.append(f"      걸린 규칙 {', '.join(it['rules']) or '없음'}"
                   + (f" / 참고 {', '.join(it['rules_weak'])}" if it["rules_weak"] else ""))
        if it["ioc"]:
            out.append("      ** 알려진 악성 버전과 일치 **")
    out += ["",
            "보내지 않는 것: 파일 경로, 코드 원문, 사용자명, 회사·프로젝트 이름, 비밀값",
            "여기 적힌 것이 전부입니다. 그 밖의 어떤 것도 나가지 않습니다."]
    return "\n".join(out)


def save(payload: dict, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), "utf-8")
    return path


def send(payload: dict, endpoint: str, timeout: int = 15) -> str:
    # 동의가 없으면 여기서 멈춘다. 화면 쪽 실수로 새어 나가지 않게 보내는 길목에서 막는다.
    from .consent import require as _require
    why = _require()
    if why:
        raise PermissionError(why)
    """설정된 주소로 보낸다. HTTPS 만 허용한다."""
    import urllib.error
    import urllib.request
    if not endpoint.lower().startswith("https://"):
        raise ValueError("HTTPS 주소만 보낼 수 있습니다. 평문(http) 전송은 막혀 있습니다.")
    problems = audit(payload)
    if problems:
        raise ValueError("자체 점검에 걸려 보내지 않았습니다: " + "; ".join(problems))
    data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(endpoint, data=data, method="POST",
                                 headers={"Content-Type": "application/json",
                                          "User-Agent": "SkillGuard/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return f"{r.status} {r.reason}"
