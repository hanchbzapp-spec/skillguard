# -*- coding: utf-8 -*-
"""화면에 보이는 글의 언어를 컴퓨터 설정에 맞춘다.

설계 원칙 — 코드 안의 글자는 그대로 한국어로 둔다.
판정값("사용 금지")은 프로그램이 비교에 쓰는 값이라 바꾸면 동작이 깨진다.
그래서 번역은 '보여주기 직전'에만 한다. 사전에 없는 글은 한국어가 그대로
나온다. 반쯤 번역된 화면이 나올 수는 있어도, 글이 사라지지는 않는다.

지원: 한국어(ko), 영어(en). 그 밖의 언어는 영어로 나온다.
"""
import locale
import os
import sys

_LANG = None


def _from_windows():
    """윈도우 사용자 표시 언어. 제어판 설정을 그대로 읽는다."""
    try:
        import ctypes
        lcid = ctypes.windll.kernel32.GetUserDefaultUILanguage()
        buf = ctypes.create_unicode_buffer(85)
        if ctypes.windll.kernel32.LCIDToLocaleName(lcid, buf, 85, 0):
            return buf.value          # 예: ko-KR, en-US, ja-JP
    except Exception:
        pass
    return ""


def detect() -> str:
    """ko 또는 en 을 돌려준다. 우선순위는 설정 > 환경변수 > OS."""
    tag = ""
    if os.environ.get("SKILLGUARD_LANG"):
        tag = os.environ["SKILLGUARD_LANG"]
    if not tag and sys.platform == "win32":
        tag = _from_windows()
    if not tag:
        for key in ("LC_ALL", "LC_MESSAGES", "LANG"):
            if os.environ.get(key):
                tag = os.environ[key]
                break
    if not tag:
        try:
            tag = locale.getdefaultlocale()[0] or ""
        except Exception:
            tag = ""
    return "ko" if str(tag).lower().replace("_", "-").startswith("ko") else "en"


def lang() -> str:
    global _LANG
    if _LANG is None:
        _LANG = detect()
    return _LANG


def set_lang(code: str):
    """사용자가 설정에서 직접 고른 경우. auto 면 다시 자동 판별한다."""
    global _LANG
    _LANG = None if not code or code == "auto" else ("ko" if code == "ko" else "en")


def t(text: str) -> str:
    """한국어 원문을 받아 현재 언어로 돌려준다. 없으면 원문 그대로."""
    if lang() == "ko":
        return text
    return EN.get(text, text)


_ = t


def tf(text: str, **kw) -> str:
    """{이름} 자리를 채워 쓰는 문장."""
    try:
        return t(text).format(**kw)
    except (KeyError, IndexError):
        return text.format(**kw)


try:
    from .lang_en import WORDS as EN
except ImportError:                     # 사전이 없어도 프로그램은 돈다
    EN = {}


def add(pairs: dict):
    EN.update(pairs)
