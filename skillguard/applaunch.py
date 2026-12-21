# -*- coding: utf-8 -*-
"""화면을 '브라우저 탭'이 아니라 '프로그램 창'으로 띄운다.

크롬·엣지의 --app 모드는 주소창과 탭이 없는 창을 연다.
작업표시줄에도 그 페이지의 아이콘으로 따로 올라가서,
쓰는 사람 입장에서는 보통의 설치형 프로그램과 구분되지 않는다.

둘 다 없으면 기본 브라우저로 연다 — 못 여는 것보다는 낫다.
"""
import os
import shutil
import subprocess
import sys
import webbrowser
from pathlib import Path

WIDTH, HEIGHT = 1180, 840

# 윈도우에 거의 항상 있는 순서대로. 엣지가 먼저인 이유는
# 윈도우에 기본 포함이라 없을 확률이 가장 낮기 때문.
_WIN_CANDIDATES = (
    r"%ProgramFiles(x86)%\Microsoft\Edge\Application\msedge.exe",
    r"%ProgramFiles%\Microsoft\Edge\Application\msedge.exe",
    r"%ProgramFiles%\Google\Chrome\Application\chrome.exe",
    r"%ProgramFiles(x86)%\Google\Chrome\Application\chrome.exe",
    r"%LocalAppData%\Google\Chrome\Application\chrome.exe",
)
_PATH_NAMES = ("msedge", "chrome", "google-chrome", "chromium", "chromium-browser")


def find_browser() -> str:
    """--app 모드를 쓸 수 있는 브라우저의 실행 파일 경로. 없으면 빈 문자열."""
    if os.name == "nt":
        for raw in _WIN_CANDIDATES:
            p = Path(os.path.expandvars(raw))
            # expandvars 는 없는 변수를 그대로 남기므로 % 가 남아 있으면 버린다
            if "%" not in str(p) and p.is_file():
                return str(p)
    for name in _PATH_NAMES:
        found = shutil.which(name)
        if found:
            return found
    return ""


def app_command(exe: str, url: str) -> list:
    """실제로 실행할 명령. 시험하기 쉽게 따로 뺀다."""
    return [
        exe,
        f"--app={url}",
        f"--window-size={WIDTH},{HEIGHT}",
        "--no-first-run",
        "--no-default-browser-check",
    ]


def open_app(url: str) -> str:
    """화면을 연다. 어떤 방법으로 열었는지 돌려준다: 'app' 또는 'browser'."""
    exe = find_browser()
    if exe:
        try:
            kw = {}
            if os.name == "nt":
                # 창 없이 조용히 띄운다
                kw["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)
            subprocess.Popen(app_command(exe, url),
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL, **kw)
            return "app"
        except Exception:
            pass  # 아래 기본 브라우저로 넘어간다
    try:
        webbrowser.open(url)
    except Exception:
        pass
    return "browser"
