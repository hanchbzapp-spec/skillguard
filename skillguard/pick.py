# -*- coding: utf-8 -*-
"""폴더·파일을 고르는 운영체제 대화상자.

웹 화면의 파일 선택은 보안 때문에 실제 경로를 알려주지 않는다.
그래서 같은 PC에서 도는 이쪽에서 운영체제 대화상자를 띄워 경로를 받는다.

별도 프로세스로 띄우는 이유: 트레이가 이미 Tk 를 하나 돌리고 있는데
서버 스레드에서 Tk 를 또 만들면 충돌하거나 멈춘다.
"""
import subprocess
import sys
from pathlib import Path

TIMEOUT = 300          # 5분. 사람이 창을 열어 둔 채 자리를 비울 수 있다

_CODE = r'''
import sys, tkinter, tkinter.filedialog as fd
r = tkinter.Tk(); r.withdraw()
r.attributes("-topmost", True)      # 앱 창 뒤로 숨지 않게
if sys.argv[1] == "dir":
    p = fd.askdirectory(title="검사할 폴더를 고르세요")
else:
    p = fd.askopenfilename(title="검사할 파일을 고르세요")
r.destroy()
sys.stdout.write(p or "")
'''


def _python() -> str:
    """대화상자를 띄울 파이썬. pythonw 로 돌고 있어도 그대로 쓸 수 있다."""
    exe = sys.executable or ""
    # pythonw 로도 되지만, 콘솔 없는 환경에서 더 안전하게 python 쪽을 고른다
    if exe.lower().endswith("pythonw.exe"):
        cand = Path(exe).with_name("python.exe")
        if cand.is_file():
            return str(cand)
    return exe


def ask(kind: str = "dir") -> str:
    """고른 경로. 취소했거나 못 띄우면 빈 문자열."""
    if kind not in ("dir", "file"):
        kind = "dir"
    exe = _python()
    if not exe:
        return ""
    try:
        r = subprocess.run([exe, "-c", _CODE, kind],
                           capture_output=True, text=True, timeout=TIMEOUT)
    except Exception:
        return ""
    p = (r.stdout or "").strip()
    if not p:
        return ""
    try:
        q = Path(p)
        if not q.exists():
            return ""
        # 고른 종류와 실제가 맞는지 본다
        if kind == "dir" and not q.is_dir():
            return ""
        if kind == "file" and not q.is_file():
            return ""
        return str(q)
    except OSError:
        return ""
