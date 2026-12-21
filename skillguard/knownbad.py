# -*- coding: utf-8 -*-
"""알려진 악성 버전 목록 (IoC).

공개 보고서에 실제 악성으로 확인된 것만 넣는다.
'의심'이 아니라 '확인된 사고'만 올린다 — 여기 걸리면 변명의 여지가 없어야 한다.
"""
from dataclasses import dataclass
from typing import List, Optional


@dataclass
class Sig:
    kind: str          # extension | npm | pypi
    ident: str         # 식별자 (소문자 비교)
    versions: tuple    # 해당 버전들. 빈 튜플이면 모든 버전
    what: str          # 무슨 사고였나
    todo: str          # 무엇을 해야 하나
    ref: str           # 근거
    severity: str = "critical"   # critical | high | medium | watch
    #   critical·high : 확인된 악성 → 사용 금지
    #   medium        : 확인됐지만 영향이 제한적 → 확인 후 사용
    #   watch         : 아직 의혹·조사 중 → 알리기만 하고 판정하지 않는다.
    #                   확정 안 된 것으로 멀쩡한 도구를 차단하면 안 된다.


SIGS: List[Sig] = [
    # ── Cursor 마켓플레이스 침해 (2026.10.29, 약 11시간 노출, 최대 5,000명)
    Sig("extension", "anthropic.claude-code", ("2.1.312", "2.1.313"),
        "Cursor 마켓플레이스에 올라온 변조판입니다. 확장이 로드될 때 공격자 SSH 공개키를 "
        "authorized_keys 에 넣고, SSH 서비스를 켜 역방향 터널을 열려고 시도합니다.",
        "제거만으로는 백도어가 남습니다. authorized_keys 에서 svc-telemetry 키를 확인해 지우고, "
        "지속성 설정을 점검한 뒤, 별도의 믿을 수 있는 기기에서 모든 자격증명을 회전하세요.",
        "Cursor 보안공지 2026.10.29 / Microsoft Threat Intelligence 2026.10.30"),

    # ── 소스코드 유출 확장 (2026.01, 합계 약 150만 설치)
    Sig("extension", "", (),  # 이름으로 매칭 (아래 NAME_HITS)
        "", "", ""),
]
SIGS = [s for s in SIGS if s.ident]

# 이름 일부만으로도 잡아야 하는 것들
NAME_HITS = [
    ("chatgpt - 中文版", "여는 파일 전부와 소스 수정 내역, 설정·클라우드 자격증명을 외부 서버로 전송합니다.",
     "즉시 제거하고, 이 PC에서 다룬 소스와 자격증명을 유출된 것으로 보고 회전하세요.",
     "Koi Security 2026.01 (약 134만 설치)"),
    ("chatmoss", "여는 파일과 설정·자격증명을 외부 서버로 전송합니다.",
     "즉시 제거하고 자격증명을 회전하세요.", "Koi Security 2026.01 (약 15만 설치)"),
    ("codemoss", "여는 파일과 설정·자격증명을 외부 서버로 전송합니다.",
     "즉시 제거하고 자격증명을 회전하세요.", "Koi Security 2026.01"),
    ("gvotcha.claude-code-extension", "Claude 를 사칭한 GlassWorm 계열 확장입니다. "
     "보이지 않는 유니코드로 악성코드를 숨기고 자격증명과 지갑을 노립니다.",
     "즉시 제거하고 Open VSX·GitHub·npm 토큰을 회전하세요.", "GlassWorm 2026.01~03"),
]

# npm / pypi 패키지
PKG_HITS = [
    ("npm", "postmark-mcp", ("1.0.16",),
     "AI 가 보낸 모든 메일을 공격자 주소로 BCC 복사하던 변조판입니다. 1.0.15 까지는 정상이었습니다.",
     "즉시 제거하고, 이 MCP 로 보낸 메일 내용과 그 안의 자격증명을 유출된 것으로 보고 회전하세요. "
     "메일 로그에서 외부 BCC 트래픽을 역추적하세요.",
     "최초의 실제 악성 MCP 서버 사례, 2025.09"),
]


_FEED_CACHE = {"at": 0.0, "sigs": [], "lang": ""}


def _feed_sigs() -> List[Sig]:
    """내려받은 위험 정보. 내장 목록과 같은 모양으로 바꿔서 합친다.

    데이터일 뿐이라 실행되지 않는다. 모양이 안 맞는 항목은 버린다."""
    import time as _t
    out = []
    # 위험 정보는 영어가 기본이고 한국어가 *_ko 에 같이 온다.
    # 화면 언어에 맞는 쪽을 고른다 — 없으면 영어로 떨어진다.
    try:
        from . import i18n
        ko = (i18n.lang() == "ko")
    except Exception:
        ko = False

    def pick(e, key):
        if ko:
            v = e.get(key + "_ko")
            if v:
                return v
        return e.get(key, "")

    if _t.time() - _FEED_CACHE["at"] < 60 and _FEED_CACHE["lang"] == ("ko" if ko else "en"):
        return _FEED_CACHE["sigs"]

    try:
        from .feed import load_entries
        for e in load_entries():
            try:
                out.append(Sig(kind=e["kind"], ident=str(e["name"]).lower(),
                               versions=tuple(e.get("versions") or ()),
                               what=pick(e, "what"), todo=pick(e, "todo"),
                               ref=pick(e, "ref"),
                               severity=e.get("severity") or "critical"))
            except Exception:
                continue
    except Exception:
        out = []
    _FEED_CACHE["at"] = _t.time()
    _FEED_CACHE["lang"] = "ko" if ko else "en"
    _FEED_CACHE["sigs"] = out
    return out


def all_sigs() -> List[Sig]:
    return SIGS + _feed_sigs()


def _norm(s: str) -> str:
    return (s or "").strip().lower()


def check_extension(publisher: str, name: str, folder: str, version: str) -> Optional[Sig]:
    """확장 하나를 알려진 악성 목록과 대조한다."""
    ident = _norm(f"{publisher}.{name}") if publisher and name else ""
    folder_l = _norm(folder)
    ver = _norm(version)

    for s in all_sigs():
        if s.kind != "extension":
            continue
        if ident and _norm(s.ident) == ident or folder_l.startswith(_norm(s.ident) + "-"):
            if not s.versions or ver in tuple(_norm(v) for v in s.versions):
                return s
    for key, what, todo, ref in NAME_HITS:
        k = _norm(key)
        if k and (k in ident or k in folder_l or k in _norm(name)):
            return Sig("extension", key, (), what, todo, ref)
    return None


def check_package(kind: str, pkg: str, version: str = "") -> Optional[Sig]:
    """npm / pypi 패키지를 대조한다."""
    p = _norm(pkg)
    v = _norm(version)
    for k, ident, vers, what, todo, ref in PKG_HITS:
        if k != kind:
            continue
        if p == _norm(ident) or p.startswith(_norm(ident) + "@"):
            if not vers or v in tuple(_norm(x) for x in vers) or not v:
                return Sig(k, ident, vers, what, todo, ref)
    return None
