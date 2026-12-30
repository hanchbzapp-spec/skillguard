# -*- coding: utf-8 -*-
"""격리할 때 스킬가드에 제보하기.

사람이 격리 창에서 직접 고른 그 한 건만 보낸다. 미리 받아 둔 동의로 대신하지 않고,
자동으로 보내는 길도 없다. 화면에 보여준 내용과 나가는 내용은 같은 객체다.

  탐지 기록   이름·종류·버전·판정·걸린 규칙·내용 지문
  의심 파일   '사용 금지' 이거나 내용에서 치명 등급이 걸렸을 때만. 규칙에 걸린 텍스트 파일만 고르고,
             키·토큰·사용자 이름은 가린다. 사람이 빼고 보낼 수 있다.

전체 경로와 걸리지 않은 파일은 담지 않는다.
"""
import json
import os
import platform
import re
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

from . import __version__, store
from .engine import SEV_ORDER, decode
from .rules import RULES

SCHEMA = "skillguard-submit/1"
MAX_FILES, MAX_EACH, MAX_ALL = 8, 64 * 1024, 200 * 1024
HIDE = "[가림]"

_KEYS = [r.rx() for r in RULES if r.id == "SC-01"]
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.S)
_JWT = re.compile(r"\beyJ[\w-]{8,}\.[\w-]{8,}\.[\w-]{5,}")
_PAIR = re.compile(r"(?i)((?:password|passwd|pwd|secret|token|api[-_ ]?key|credential|authorization)[\w-]*[\"']?\s*[:=]\s*"
                   r"[\"']?(?:bearer\s+|basic\s+)?)([A-Za-z0-9_\-./+=]{8,})(?![A-Za-z0-9_\-./+=]*[(\[])")
_URLPW = re.compile(r"(://[^/\s:@]+:)[^/\s@]+(@)")
_HOME = re.compile(r"(?i)((?:/home/|/Users/|[A-Z]:[\\/]+Users[\\/]+))([^/\\\s\"'<>|:]+)")


def scrub(text: str):
    """보내기 전에 가릴 것을 가린다. (가린 글, 가린 개수)"""
    n = 0

    def sub(rx, rep, s):
        nonlocal n
        s, k = re.subn(rx, rep, s)
        n += k
        return s
    text = sub(_PEM, HIDE, text)
    for rx in _KEYS:
        text = sub(rx, HIDE, text)
    text = sub(_JWT, HIDE, text)
    text = sub(_URLPW, lambda m: m[1] + HIDE + m[2], text)
    text = sub(_PAIR, lambda m: m[1] + HIDE, text)
    text = sub(_HOME, lambda m: m[1] + HIDE, text)
    me = Path.home().name
    if len(me) > 2:
        text = sub(re.compile(r"(?<![A-Za-z0-9])" + re.escape(me) + r"(?![A-Za-z0-9])", re.I), HIDE, text)
    return text, n


def _files(res):
    """판정의 근거가 된 텍스트 파일만. 심한 것부터."""
    root = Path(res.target)
    rank = {s: i for i, s in enumerate(SEV_ORDER)}
    out, seen, room = [], set(), MAX_ALL
    base = os.path.realpath(root)
    for f in sorted(res.strong, key=lambda f: rank.get(f.sev, 9)):
        p = root if root.is_file() else root / f.where
        rel = root.name if root.is_file() else f.where.replace("\\", "/")
        if rel in seen or len(out) >= MAX_FILES or room <= 0:
            continue
        seen.add(rel)
        real = os.path.realpath(p)
        # 폴더 밖을 가리키는 링크를 따라가면 엉뚱한 파일이 나간다
        if p.is_symlink() or not os.path.isfile(real) or not (real == base or real.startswith(base + os.sep)):
            continue
        try:
            with open(real, "rb") as fh:
                raw = fh.read(MAX_EACH + 1)
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        # 반쯤 잘린 글자나 키가 남지 않게, 자를 때는 줄 끝에서 자른다. 한 줄짜리면 보내지 않는다
        cut = len(raw) > MAX_EACH
        if cut:
            raw = raw[:MAX_EACH].rpartition(b"\n")[0]
            if not raw:
                continue
        text, hid = scrub(decode(raw))
        if len(text.encode("utf-8", "replace")) > room:
            continue
        room -= len(text.encode("utf-8", "replace"))
        out.append({"name": scrub(rel)[0][:160], "text": text, "cut": cut, "hidden": hid})
    return out


def endpoint(conf: dict) -> str:
    """보낼 곳. 연결을 꺼 둔 사람에게는 제보도 권하지 않는다."""
    if conf.get("telemetry") is False:
        return ""
    base = (conf.get("feed_url") or "").strip().rstrip("/")
    return base + "/report" if base.lower().startswith("https://") and urlparse(base).hostname else ""


def build(res, conf: dict) -> dict:
    from .feed import current
    try:
        feed = current()[0]
    except Exception:
        feed = ""
    who = ""
    if conf.get("telemetry_id") is not False:
        from .share import device_id
        who = device_id()
    ver = ""
    try:
        from .provenance import collect
        got = collect(res.target, res.kind)
        ver = got[0].version if got else ""
    except Exception:
        pass
    known = sorted({m for f in res.findings if f.rule_id.startswith("IOC-")
                    for m in re.findall(r"\[([^\]]+)\]", f.msg)[:1]})
    return {
        "schema": SCHEMA, "app": __version__, "feed": feed or "",
        "os": platform.system(), "device": who,
        "item": {
            "name": scrub(res.target.name)[0][:80], "kind": res.kind, "version": str(ver or "")[:40],
            "verdict": res.verdict, "score": res.score, "fingerprint": res.fingerprint,
            "rules": sorted({f.rule_id for f in res.strong})[:30],
            "rules_weak": sorted({f.rule_id for f in res.weak})[:30],
            "known": [k[:80] for k in known[:10]],
        },
        "files": _files(res) if res.verdict == "사용 금지" or res.critical_content else [],
    }


def _post(url: str, data: bytes, timeout: int = 12) -> bytes:
    req = urllib.request.Request(url, data=data, method="POST", headers={
        "Content-Type": "application/json", "User-Agent": "SkillGuard"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read(4096)


def send(payload: dict, conf: dict) -> bool:
    url = endpoint(conf)
    if not url:
        return False
    try:
        return bool(json.loads(_post(url, json.dumps(payload, ensure_ascii=False).encode("utf-8"))).get("ok"))
    except Exception as exc:
        store.log(f"제보 실패 {exc.__class__.__name__}")
        return False
