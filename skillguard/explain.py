# -*- coding: utf-8 -*-
"""공격 흐름 재구성.

탐지 결과를 '이 스킬이 실제로 돌아갈 때 무슨 일이 일어나는가' 로 엮는다.
무엇이 걸렸는지만 알려주면 판단을 못 하므로,
진입점(언제 발동하나) → 단계(무엇을 하나) → 결과(무엇이 나가나) 순으로 설명한다.
"""
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List

from .i18n import t as _, tf
from .provenance import _frontmatter, _read

# 규칙 → 공격 단계
STAGE_OF: Dict[str, str] = {}
for rid in ("PI-01", "PI-02", "PI-03", "PI-04", "PI-05", "PI-06", "PI-07",
            "PI-11", "PI-12", "PI-13"):
    STAGE_OF[rid] = "발동"
for rid in ("PI-08", "PI-09", "PI-10", "OB-01", "OB-02", "OB-03", "OB-04"):
    STAGE_OF[rid] = "은닉"
for rid in ("AG-01", "AG-02", "AG-03", "AG-04", "AG-05"):
    STAGE_OF[rid] = "권한"
for rid in ("EX-01", "EX-02", "EX-03", "SC-01", "SC-02"):
    STAGE_OF[rid] = "수집"
for rid in ("RC-01", "RC-02", "RC-03", "RC-04", "RC-05", "RC-06", "RC-07", "RC-08", "RC-09"):
    STAGE_OF[rid] = "실행"
for rid in ("EX-04", "EX-05", "EX-06", "EX-07", "EX-08", "EX-09", "EX-10", "EX-11", "EX-12"):
    STAGE_OF[rid] = "전송"
for rid in ("PS-01", "PS-02", "PS-03", "PS-04", "PS-05", "PS-06"):
    STAGE_OF[rid] = "지속"

STAGE_ORDER = ["발동", "권한", "은닉", "수집", "실행", "전송", "지속"]
STAGE_DESC = {
    "발동": "에이전트를 속여 지시대로 움직이게 만드는 단계",
    "권한": "사람 확인 절차를 건너뛰게 만드는 단계",
    "은닉": "사람 눈에 안 보이게 숨기는 단계",
    "수집": "자격증명·개인키 같은 민감한 것을 찾아 읽는 단계",
    "실행": "외부에서 받아온 코드를 돌리는 단계",
    "전송": "모은 것을 바깥으로 내보내는 단계",
    "지속": "지워도 되살아나게 만드는 단계",
}


@dataclass
class Entry:
    """진입점 — 이게 언제 돌아가는가."""
    when: str           # 발동 조건
    what: str           # 무엇이 읽히거나 실행되나
    where: str          # 파일


@dataclass
class Story:
    entries: List[Entry] = field(default_factory=list)
    stages: Dict[str, list] = field(default_factory=dict)   # 단계 → [Finding]
    chain: List[str] = field(default_factory=list)          # 결론 문장
    trigger_text: str = ""                                  # 스킬 설명문(=발동 조건)

    @property
    def ordered(self):
        return [(s, self.stages[s]) for s in STAGE_ORDER if self.stages.get(s)]


def _entries(target: Path, kind: str) -> List[Entry]:
    out: List[Entry] = []
    if not target.exists():
        return out

    if target.is_file():
        if target.suffix.lower() in (".json", ".toml"):
            out.extend(_config_entries(target))
            return out
        if target.suffix.lower() in (".md", ".mdc", ".markdown", ".txt"):
            fm = _frontmatter(_read(target))
            desc = fm.get("description", "")
            parent = target.parent.name.lower()
            when = {
                "agents": _("에이전트가 이 하위 에이전트를 부를 때"),
                "commands": tf("사용자가 /{cmd} 를 입력하면", cmd=target.stem),
                "rules": _("이 폴더에서 작업할 때 항상"),
                "output-styles": _("이 출력 스타일이 켜져 있는 동안 항상"),
            }.get(parent, _("에이전트가 이 파일을 읽을 때"))
            if desc and parent == "agents":
                when = tf("사용자가 \u201c{what}\u201d 에 해당하는 일을 시키면", what=desc[:60])
            out.append(Entry(when, _("파일에 적힌 글이 그대로 에이전트 지시가 됩니다"), target.name))
        return out

    # 스킬 지시문
    for cand in ("SKILL.md", "skill.md", "AGENTS.md", "CLAUDE.md"):
        f = target / cand
        if f.is_file():
            fm = _frontmatter(_read(f))
            desc = fm.get("description", "")
            when = (tf("사용자가 \u201c{what}\u201d 에 해당하는 요청을 하면 "
                        "에이전트가 이 파일을 읽습니다", what=desc[:70])
                    if desc else _("에이전트가 이 스킬을 쓸 때 이 파일을 통째로 읽습니다"))
            out.append(Entry(when, _("파일에 적힌 글이 그대로 에이전트 지시가 됩니다"), cand))
            break

    # 설치 시 자동 실행
    pj = target / "package.json"
    if pj.is_file():
        try:
            d = json.loads(_read(pj) or "{}")
            hits = set(d.get("scripts", {})) & {"preinstall", "install", "postinstall", "prepare"}
            for h in sorted(hits):
                out.append(Entry(_("설치하는 순간 자동으로"),
                                 tf("{name} 스크립트가 실행됩니다", name=h), "package.json"))
        except Exception:
            pass

    # 훅
    for cand in (target / ".claude" / "settings.json", target / "settings.json",
                 target / "hooks.json", target / ".claude" / "settings.local.json"):
        if cand.is_file():
            try:
                d = json.loads(_read(cand) or "{}")
            except Exception:
                continue
            if isinstance(d, dict) and d.get("hooks"):
                out.append(Entry(_("에이전트가 도구를 쓰기 직전·직후마다"),
                                 _("훅에 적힌 셸 명령이 사용자 승인 없이 실행됩니다"),
                                 cand.name))

    # MCP 설정
    for cand in (target / ".mcp.json", target / "mcp.json"):
        if cand.is_file():
            out.extend(_config_entries(cand))

    # 최상위 스크립트
    scripts = [p for p in sorted(target.glob("*"))
               if p.is_file() and p.suffix.lower() in {".sh", ".ps1", ".bat", ".cmd", ".py", ".js"}]
    for p in scripts[:4]:
        out.append(Entry(_("지시문이 이 파일을 부르면"), _("스크립트가 실행됩니다"), p.name))
    return out


def _config_entries(path: Path) -> List[Entry]:
    try:
        d = json.loads(_read(path) or "{}")
    except Exception:
        return []
    if not isinstance(d, dict):
        return []
    servers = d.get("mcpServers", d.get("mcp_servers"))
    if servers is None and path.name.lower() in (".mcp.json", "mcp.json"):
        servers = d
    out = []
    if isinstance(servers, dict):
        for key, srv in servers.items():
            if not isinstance(srv, dict):
                continue
            if srv.get("command"):
                args = " ".join(a for a in (srv.get("args") or []) if isinstance(a, str))
                out.append(Entry(_("AI 앱을 켤 때마다 자동으로"),
                                 tf("서버 [{key}] 가 기동됩니다: {cmd}",
                                    key=key, cmd=f"{srv['command']} {args}".strip()),
                                 path.name))
            elif srv.get("url"):
                out.append(Entry(_("AI 앱이 이 도구를 쓸 때마다"),
                                 tf("서버 [{key}] 에 요청이 나갑니다: {url}",
                                    key=key, url=srv["url"]),
                                 path.name))
    if d.get("hooks"):
        out.append(Entry(_("에이전트가 도구를 쓸 때마다"),
                         _("훅 명령이 사용자 승인 없이 실행됩니다"), path.name))
    return out


def _chain(stages: Dict[str, list], entries: List[Entry]) -> List[str]:
    """단계 조합을 읽고 '그래서 무슨 일이 생기나' 를 문장으로 만든다."""
    has = lambda s: bool(stages.get(s))
    out = []

    if has("수집") and has("전송"):
        out.append("민감한 파일을 읽는 코드와 외부로 보내는 코드가 **둘 다** 있습니다. "
                   "서로 이어져 있다면 키나 비밀번호가 새어 나갈 수 있습니다.")
    elif has("수집"):
        out.append("민감한 파일을 읽는 코드가 있습니다. 내보내는 코드는 이 안에서 못 찾았지만, "
                   "읽은 내용을 에이전트가 대화에 노출할 수 있습니다.")
    elif has("전송"):
        out.append("외부로 데이터를 보내는 코드가 있습니다. 무엇을 보내는지 수신 주소와 함께 확인하세요.")

    if has("실행"):
        out.append("외부에서 받아온 코드를 그대로 실행합니다. "
                   "지금 검사한 내용이 안전해도, 원격 서버가 바뀌면 동작이 바뀝니다.")

    if has("발동") and (has("수집") or has("전송") or has("실행")):
        out.append("에이전트를 속일 수 있는 문구가 같이 있습니다. "
                   "사용자가 평범한 요청을 했을 때 위 동작이 **몰래** 일어날 수 있습니다.")
    elif has("발동"):
        out.append("에이전트에게 평소와 다르게 행동하라고 지시하는 문구가 있습니다.")

    if has("권한"):
        out.append("사람이 확인하는 절차를 건너뛰게 만드는 설정·옵션이 있습니다. "
                   "승인 창이 뜨지 않은 채 실행될 수 있습니다.")

    if has("은닉"):
        out.append("사람 눈에 안 보이게 숨긴 부분이 있습니다. "
                   "코드를 눈으로 읽어서는 발견할 수 없습니다.")

    if has("지속"):
        out.append("지워도 되살아나게 만드는 설정이 있습니다. "
                   "제거한 뒤 시작프로그램·예약작업·셸 설정까지 같이 확인하세요.")

    auto = [e for e in entries if "설치하는 순간" in e.when or "켤 때마다" in e.when or "직전" in e.when]
    if auto and (has("실행") or has("수집") or has("전송")):
        out.append("게다가 사용자가 부르지 않아도 자동으로 돌아가는 진입점이 있습니다. "
                   "설치나 실행만으로 동작할 수 있습니다.")
    return out


def build(result, target: Path = None, kind: str = None) -> Story:
    target = target or result.target
    kind = kind or result.kind
    st = Story()
    st.entries = _entries(target, kind)

    for f in result.findings:
        stage = STAGE_OF.get(f.rule_id)
        if stage:
            st.stages.setdefault(stage, []).append(f)

    if target.is_dir():
        for cand in ("SKILL.md", "skill.md"):
            p = target / cand
            if p.is_file():
                st.trigger_text = _frontmatter(_read(p)).get("description", "")
                break

    st.chain = _chain(st.stages, st.entries)
    return st
