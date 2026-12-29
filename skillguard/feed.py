# -*- coding: utf-8 -*-
"""위험 정보 받기 — 데이터만, 코드는 절대 아니다.

**이 파일의 존재 이유이자 가장 중요한 제약**

SkillGuard 가 막으려는 사건들은 전부 '믿고 받은 업데이트'로 일어났다.
postmark-mcp 1.0.16, 커서 claude-code 2.1.313, GlassWorm — 셋 다
정상 경로로 배포된 업데이트였다. 그러므로 이 프로그램이 인터넷에서
코드를 받아 실행하는 순간, 자기가 경고하는 바로 그 물건이 된다.

그래서 여기서는 **데이터만** 받는다.

  받는 것  — JSON. 알려진 악성 패키지 이름·버전·출처. 실행되지 않는다.
  안 받는 것 — 프로그램 코드. 새 버전이 있으면 '주소만' 알려 주고,
               내려받아 설치하는 것은 사람이 직접 한다.

받은 JSON 도 믿지 않는다. 다음을 전부 통과해야 반영한다.
  1. https 이고, 설정된 주소와 호스트가 같을 것
  2. 크기 상한 안일 것
  3. index.json 에 적힌 sha256 과 본문 해시가 같을 것
  4. 정해진 모양(스키마)일 것 — 모르는 자료형은 버린다
  5. 하나라도 어긋나면 **이전 데이터를 그대로 둔다**
"""
import hashlib
import json
import re
import ssl
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Optional, Tuple

from . import store

LOCAL = store.HOME / "feed.json"
BUNDLED = Path(__file__).parent / "feed_bundled.json"    # 배포본에 들어 있는 목록
STATE = store.HOME / "feed-state.json"
MAX_BYTES = 5 * 1024 * 1024
TIMEOUT = 15

# 받아들이는 항목의 모양. 여기 없는 열쇠는 버린다.
FIELDS = {
    "id": str, "kind": str, "name": str, "versions": list,
    "publisher": str, "severity": str, "what": str, "todo": str,
    "ref": str, "added": str,
    # 한국어 화면용. 1.3.0 까지는 여기 없어서 받자마자 버려졌다
    "what_ko": str, "todo_ko": str, "ref_ko": str,
}
MAX_TEXT = 2000              # 이름이 여럿 묶인 항목이 중간에 잘리지 않을 만큼
KINDS = {"extension", "npm", "pypi", "skill", "plugin", "mcp"}
# watch = 아직 확정되지 않은 이슈. 목록에는 올리되 판정은 내리지 않는다.
SEVERITIES = {"critical", "high", "medium", "watch"}


def _get(url: str, base: str) -> bytes:
    """https 로만, 설정된 호스트로만, 상한 안에서만 받는다."""
    u = urllib.parse.urlparse(url)
    b = urllib.parse.urlparse(base)
    if u.scheme != "https":
        raise ValueError("https 가 아닙니다")
    if u.hostname != b.hostname:
        raise ValueError(f"설정된 주소의 호스트가 아닙니다: {u.hostname}")
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers={"User-Agent": "SkillGuard"})
    with urllib.request.urlopen(req, timeout=TIMEOUT, context=ctx) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("파일이 너무 큽니다")
    return data


def _clean(entries) -> list:
    """모르는 것은 통과시키지 않는다. 화이트리스트 방식."""
    out = []
    if not isinstance(entries, list):
        return out
    for e in entries[:5000]:
        if not isinstance(e, dict):
            continue
        row = {}
        ok = True
        for k, typ in FIELDS.items():
            v = e.get(k, [] if typ is list else "")
            if not isinstance(v, typ):
                ok = False
                break
            row[k] = ([str(x)[:60] for x in v[:40]] if typ is list else str(v)[:MAX_TEXT])
        if not ok or not row["id"] or not row["name"]:
            continue
        if row["kind"] not in KINDS or row["severity"] not in SEVERITIES:
            continue
        out.append(row)
    return out


def state() -> dict:
    try:
        return json.loads(STATE.read_text("utf-8"))
    except Exception:
        return {}


def _save_state(d: dict):
    store.ensure()
    try:
        STATE.write_text(json.dumps(d, ensure_ascii=False), "utf-8")
    except OSError:
        pass


def local_version() -> str:
    return state().get("feed_version", "")


def _marks() -> str:
    """확인 요청에 붙일 표시. 버전과(켜 두었다면) 설치 식별자.

    IP 는 어차피 서버가 보지만, 여기서 보내는 것은 이게 전부다 —
    검사 내용이나 파일 경로는 절대 붙이지 않는다.
    """
    from urllib.parse import urlencode
    from . import store, __version__
    try:
        conf = store.load_conf()
    except Exception:
        conf = {}
    if conf.get("telemetry") is False:
        return ""
    q = {"v": __version__, "f": local_version() or ""}
    if conf.get("telemetry_id") is not False:
        try:
            from .share import device_id
            q["d"] = device_id()
        except Exception:
            pass
    return "?" + urlencode({k: v for k, v in q.items() if v})


def check(base: str) -> Optional[dict]:
    """서버의 index.json 만 본다. 가볍고, 데이터를 바꾸지 않는다.

    돌려주는 값: {feed_version, feed_sha256, count, published,
                  app_version, app_url, newer(bool), app_newer(bool)}
    """
    base = base.rstrip("/")
    # 어차피 보내는 요청에 버전을 실어 보낸다. 배포하는 쪽에서 "몇 명이
    # 어느 버전을 돌리고 있나" 를 알 수 있고, 따로 통신을 더 하지 않는다.
    # 설치 식별자는 끄면 안 간다 — store.py 의 telemetry 설정.
    raw = _get(base + "/data/index.json" + _marks(), base)
    idx = json.loads(raw.decode("utf-8"))
    if not isinstance(idx, dict):
        raise ValueError("index.json 모양이 다릅니다")
    st = state()
    from . import __version__ as cur_app
    return {
        "feed_version": str(idx.get("feed_version", ""))[:40],
        "feed_sha256": str(idx.get("feed_sha256", ""))[:64],
        "count": int(idx.get("count", 0) or 0),
        "published": str(idx.get("published", ""))[:40],
        "app_version": str(idx.get("app_version", ""))[:20],
        "app_url": str(idx.get("app_url", ""))[:300],
        "newer": str(idx.get("feed_version", "")) != st.get("feed_version", ""),
        "app_newer": _ver(str(idx.get("app_version", "0"))) > _ver(cur_app),
    }


def _ver(s: str) -> tuple:
    out = []
    for part in str(s).split("."):
        digits = "".join(c for c in part if c.isdigit())
        out.append(int(digits) if digits else 0)
    return tuple(out + [0, 0, 0])[:3]


def apply(base: str) -> Tuple[bool, str]:
    """위험 정보만 받아 반영한다. 코드는 받지 않는다."""
    base = base.rstrip("/")
    try:
        info = check(base)
    except Exception as exc:
        return False, f"확인 실패 — {exc}"
    if not info["newer"]:
        return False, "이미 최신입니다."

    try:
        raw = _get(base + "/data/feed.json", base)
    except Exception as exc:
        return False, f"내려받기 실패 — {exc}"

    got = hashlib.sha256(raw).hexdigest()
    if info["feed_sha256"] and got != info["feed_sha256"]:
        return False, "해시가 맞지 않습니다. 반영하지 않았습니다."

    try:
        doc = json.loads(raw.decode("utf-8"))
        entries = _clean(doc.get("entries"))
    except Exception as exc:
        return False, f"내용을 읽지 못했습니다 — {exc}"
    if not entries:
        return False, "쓸 수 있는 항목이 없습니다. 반영하지 않았습니다."

    store.ensure()
    tmp = LOCAL.with_suffix(".tmp")
    tmp.write_text(json.dumps({"feed_version": info["feed_version"],
                               "entries": entries}, ensure_ascii=False), "utf-8")
    tmp.replace(LOCAL)                      # 한 번에 바꾼다 — 반쯤 쓰인 파일이 남지 않게
    _save_state(dict(state(), feed_version=info["feed_version"],
                     applied_at=time.strftime("%Y-%m-%d %H:%M:%S"),
                     count=len(entries)))
    return True, f"위험 정보 {len(entries)}건을 반영했습니다. (버전 {info['feed_version']})"


def load_entries() -> list:
    """검사 엔진이 쓰는 목록. 받은 것과 내장된 것 중 새 것을 쓴다.

    내장본이 있어야 처음 켠 PC 나 인터넷이 막힌 PC 에서도 목록 전체로 검사한다."""
    return current()[1]


def _read(path: Path) -> Tuple[str, list]:
    try:
        d = json.loads(path.read_text("utf-8"))
        return str(d.get("feed_version", "")), _clean(d.get("entries"))
    except Exception:
        return "", []


def _num(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s))


def current() -> Tuple[str, list]:
    """(버전, 항목들)"""
    lv, le = _read(LOCAL)
    bv, be = _read(BUNDLED)
    if le and (not be or _num(lv) > _num(bv)):
        return lv, le
    return (bv, be) if be else (lv, le)
