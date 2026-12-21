# -*- coding: utf-8 -*-
"""제보 동의.

검사 결과를 중앙으로 보내는 것은 '어느 PC에 무엇이 깔려 있나' 를 모으는 일이다.
이건 근로자 모니터링에 해당할 수 있어서, 무엇을·왜·얼마나 보관하는지 먼저 알리고
동의를 받아야 한다. 동의가 없으면 이 파일의 require() 가 막는다.

기본값은 '보내지 않음' 이다. 아무것도 안 하면 아무것도 나가지 않는다.
"""
import json
import time
from typing import Optional

from . import store

STATE = None          # store.HOME 아래. 아래에서 늦게 묶는다
VERSION = "1"         # 고지 내용이 바뀌면 올린다. 올리면 다시 받아야 한다.

# 화면과 문서가 같은 말을 하도록 여기 한 곳에만 적는다.
COLLECTED = [
    "기기 구분값 (이름이 아니라 되돌릴 수 없는 해시)",
    "운영체제 종류 (Windows / macOS)",
    "검사 시각과 검사한 개수",
    "위험으로 판정된 항목의 이름·종류·배포자·버전",
    "걸린 규칙 번호와 점수",
]
NOT_COLLECTED = [
    "파일 내용",
    "전체 경로 (폴더 구조가 드러나지 않게 해시로 바꿉니다)",
    "Windows 사용자 이름",
    "이상 없음으로 끝난 항목",
    "자격증명·토큰·키 (보내기 전 자체 점검에서 걸러냅니다)",
]
PURPOSE = "사내에 위험한 AI 확장·패키지가 얼마나 퍼져 있는지 파악하고, 대응 우선순위를 정하기 위해서입니다."
RETENTION = "보관 기간과 열람 범위는 운영 담당이 정합니다. 정해지지 않았다면 제보를 켜지 마세요."


def _path():
    store.ensure()
    return store.HOME / "consent.json"


def state() -> dict:
    try:
        d = json.loads(_path().read_text("utf-8"))
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def agreed() -> bool:
    """지금 이 고지 내용에 동의되어 있는가."""
    d = state()
    return bool(d.get("agreed")) and str(d.get("version", "")) == VERSION


def set_choice(yes: bool) -> dict:
    d = {"agreed": bool(yes), "version": VERSION,
         "at": time.strftime("%Y-%m-%d %H:%M:%S")}
    try:
        _path().write_text(json.dumps(d, ensure_ascii=False), "utf-8")
    except OSError:
        pass
    store.log(f"제보 동의 — {'동의' if yes else '동의 안 함'} (고지 v{VERSION})")
    return d


def require() -> Optional[str]:
    """보내도 되는지. 보내면 안 되면 그 이유를 돌려준다."""
    d = state()
    if not d:
        return "제보 동의를 받지 않았습니다. 설정에서 먼저 확인해 주세요."
    if not d.get("agreed"):
        return "제보에 동의하지 않으셨습니다."
    if str(d.get("version", "")) != VERSION:
        return "고지 내용이 바뀌었습니다. 설정에서 다시 확인해 주세요."
    return None


def notice() -> dict:
    """화면에 띄울 고지 내용."""
    return {"version": VERSION, "collected": COLLECTED, "not_collected": NOT_COLLECTED,
            "purpose": PURPOSE, "retention": RETENTION, "state": state()}
