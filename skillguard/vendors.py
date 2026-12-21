# -*- coding: utf-8 -*-
"""제조사 기본 구성 / 직접 추가 구분.

GPT·Cursor·Claude 어느 도구든 설치하면 딸려오는 설정 파일·확장·스킬이 있다.
그건 그 도구를 쓰기로 한 시점에 이미 받아들인 것이고,
실제로 사람이 고를 수 있는 공급망은 '직접 추가한 것' 쪽이다.

중요: 여기서 '기본'으로 분류해도 판정을 낮추지 않는다.
2026.10 Cursor 사건은 진짜 퍼블리셔 ID(anthropic.claude-code)를 단 변조판이었다.
기본이라고 안전한 게 아니라, 어디를 먼저 볼지 정하는 기준일 뿐이다.
"""
import json
import re
from pathlib import Path
from typing import Tuple

# 퍼블리셔 → 제조사
VENDOR_PUBLISHERS = {
    "anysphere": "Cursor",
    "cursor": "Cursor",
    "anthropic": "Anthropic",
    "openai": "OpenAI",
    "codeium": "Windsurf",
    "windsurf": "Windsurf",
    "ms-vscode": "Microsoft",
    "vscode": "Microsoft",
    "ms-vscode-remote": "Microsoft",
    "ms-vsliveshare": "Microsoft",
    "ms-dotnettools": "Microsoft",
    "ms-python": "Microsoft",
    "ms-toolsai": "Microsoft",
    "ms-azuretools": "Microsoft",
    "github": "GitHub",
    "google": "Google",
    "googlecloudtools": "Google",
    "redhat": "Red Hat",
}

# 제조사 앱이 스스로 쓰는 설정/상태 파일
VENDOR_FILES = {
    ".claude.json": "Anthropic",
    "claude_desktop_config.json": "Anthropic",
    "settings.json": "",          # 제조사 형식이지만 내용은 사용자 것
    "settings.local.json": "",
    "mcp_config.json": "",
    "storage.json": "",
    "state.json": "",
}

# 제조사가 같이 넣어 주는 스킬·플러그인 묶음 이름
VENDOR_BUNDLES = re.compile(r"^(anthropic-skills|claude-|cursor-|openai-|builtin-)", re.I)

KIND_KO = {"vendor": "제조사 기본", "user": "직접 추가", "mixed": "앱 설정"}


def _publisher(target: Path) -> Tuple[str, str, str]:
    pj = target / "package.json"
    if not pj.is_file():
        return "", "", ""
    try:
        d = json.loads(pj.read_text("utf-8", "replace"))
    except Exception:
        return "", "", ""
    if not isinstance(d, dict):
        return "", "", ""
    return (str(d.get("publisher", "")).strip(),
            str(d.get("name", "")).strip(),
            str(d.get("version", "")).strip())


def classify(target: Path, kind: str) -> Tuple[str, str]:
    """(구분, 제조사명) 을 돌려준다. 구분: vendor | user | mixed"""
    name = target.name.lower()

    # 앱이 스스로 쓰는 설정 파일 — 파일 자체는 제조사 것, 안의 MCP 서버는 사용자가 넣은 것
    if target.is_file():
        if name in VENDOR_FILES:
            return "mixed", VENDOR_FILES[name]
        if name in (".mcp.json", "mcp.json", "claude.md", "agents.md", ".cursorrules"):
            return "user", ""
        return "user", ""

    # 확장 — 퍼블리셔로 판단
    if kind == "extension":
        pub, _, _ = _publisher(target)
        if not pub:
            pub = target.name.split(".")[0]
        vendor = VENDOR_PUBLISHERS.get(pub.lower())
        if vendor:
            return "vendor", vendor
        return "user", ""

    # 앱이 카탈로그에서 내려받아 동기화한 스킬·플러그인.
    # 사용자가 직접 넣은 것이 아니므로 '직접 추가' 로 묶으면 안 된다.
    # 주의 — 분류만 바꾸고 판정은 낮추지 않는다. 2026.10 커서 사건의
    # 변조판은 진짜 퍼블리셔 이름을 달고 있었다.
    low = [x.lower() for x in target.parts]
    for anchor in ("skills", "plugins", "agents"):
        if anchor in low:
            i = low.index(anchor)
            if i + 1 < len(low) and low[i + 1] in ("synced", "marketplace", "catalog"):
                return "vendor", ""

    # 스킬·플러그인
    if VENDOR_BUNDLES.match(target.name):
        return "vendor", ""
    parts = [p.lower() for p in target.parts]
    if any(VENDOR_BUNDLES.match(p) for p in parts):
        return "vendor", ""
    return "user", ""


def label(kindtag: str, vendor: str) -> str:
    from .i18n import t as _
    base = _(KIND_KO.get(kindtag, kindtag))
    return f"{base} ({vendor})" if vendor else base
