# -*- coding: utf-8 -*-
"""트레이 상주 — 켜 두면 계속 지킨다.

왜 트레이여야 하는가.
  이 도구가 막으려는 공격은 '설치할 때'가 아니라 '설치한 뒤'에 일어난다.
  postmark-mcp 는 1.0.15 까지 정상이었고 1.0.16 에서 변조됐다.
  커서의 claude-code 확장도 2.1.312 까지는 멀쩡했다.
  **설치 당일에 검사했다면 전부 통과했을 것들이다.**
  그래서 한 번 검사하는 것보다 '바뀌는지 보는 것'이 핵심이다.

tkinter 에는 트레이 API 가 없다. 윈도우 트레이는 Shell_NotifyIcon 을
써야 하므로 ctypes 로 직접 부른다. 다만 이 코드는 윈도우에서만 돌고,
만든 환경에서는 실행해 볼 수 없었다. 그래서 어디서 실패하든
**조용히 죽지 않고** 작은 창으로 물러나도록 짰다.
"""
import os
import sys
import threading
import time
from pathlib import Path

from . import store
from .i18n import t as _

ICON = Path(__file__).parent / "ui" / "img" / "skillguard.ico"
ICON_ALERT = Path(__file__).parent / "ui" / "img" / "skillguard-alert.ico"

WM_APP = 0x8000
MSG_ICON = WM_APP + 1
WM_DESTROY, WM_COMMAND, WM_RBUTTONUP, WM_LBUTTONUP, WM_LBUTTONDBLCLK = 2, 0x111, 0x205, 0x202, 0x203
NIM_ADD, NIM_MODIFY, NIM_DELETE = 0, 1, 2
NIF_MESSAGE, NIF_ICON, NIF_TIP, NIF_INFO = 1, 2, 4, 0x10
IMAGE_ICON, LR_LOADFROMFILE, LR_DEFAULTSIZE = 1, 0x10, 0x40
MF_STRING, MF_SEPARATOR = 0, 0x800
TPM_RIGHTBUTTON, TPM_RETURNCMD = 2, 0x100
ID_OPEN, ID_SCAN, ID_WATCH, ID_QUIT = 1001, 1002, 1003, 1004


def _win32():
    """윈도우 전용 타입들. ctypes.wintypes 와 WINFUNCTYPE 는
    윈도우에만 있으므로 여기서만 불러온다 — 모듈 import 가
    리눅스에서 터지면 대체 창 경로까지 같이 죽는다."""
    import ctypes
    from ctypes import wintypes

    class NOTIFYICONDATA(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD), ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT), ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT), ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128), ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD), ("szInfo", wintypes.WCHAR * 256),
            ("uVersion", wintypes.UINT), ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD)]

    # LRESULT 는 64비트 윈도우에서 64비트다. c_long 으로 두면 반환값이 잘린다
    WNDPROC = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT,
                                 wintypes.WPARAM, wintypes.LPARAM)

    class WNDCLASS(ctypes.Structure):
        _fields_ = [("style", wintypes.UINT), ("lpfnWndProc", WNDPROC),
                    ("cbClsExtra", ctypes.c_int), ("cbWndExtra", ctypes.c_int),
                    ("hInstance", wintypes.HINSTANCE), ("hIcon", wintypes.HICON),
                    ("hCursor", wintypes.HANDLE), ("hbrBackground", wintypes.HBRUSH),
                    ("lpszMenuName", wintypes.LPCWSTR), ("lpszClassName", wintypes.LPCWSTR)]

    return ctypes, wintypes, NOTIFYICONDATA, WNDPROC, WNDCLASS


def _declare(ctypes, wt, NID, WNDCLASS):
    """부를 함수의 자료형을 전부 적는다.

    안 적으면 ctypes 는 숫자를 32비트 int 로 넘긴다. 윈도우 11 은 메뉴 글자를
    그릴 때 lParam 에 64비트 주소를 실어 보내는데, 그걸 DefWindowProcW 로
    넘기다 오류가 나서 **메뉴가 빈칸으로 떴다** (1.3.0 까지)."""
    u = ctypes.WinDLL("user32", use_last_error=True)
    s = ctypes.WinDLL("shell32", use_last_error=True)
    k = ctypes.WinDLL("kernel32", use_last_error=True)
    P, H, U, B, I = ctypes.POINTER, wt.HWND, wt.UINT, wt.BOOL, ctypes.c_int
    LRESULT, UINT_PTR = ctypes.c_ssize_t, ctypes.c_size_t
    for f, res, args in (
            (u.DefWindowProcW, LRESULT, (H, U, wt.WPARAM, wt.LPARAM)),
            (u.RegisterClassW, wt.ATOM, (P(WNDCLASS),)),
            (u.CreateWindowExW, H, (wt.DWORD, wt.LPCWSTR, wt.LPCWSTR, wt.DWORD, I, I, I, I,
                                    H, wt.HMENU, wt.HINSTANCE, wt.LPVOID)),
            (u.DestroyWindow, B, (H,)),
            (u.LoadImageW, wt.HANDLE, (wt.HINSTANCE, wt.LPCWSTR, U, I, I, U)),
            (u.CreatePopupMenu, wt.HMENU, ()),
            (u.AppendMenuW, B, (wt.HMENU, U, UINT_PTR, wt.LPCWSTR)),
            (u.DestroyMenu, B, (wt.HMENU,)),
            (u.TrackPopupMenu, B, (wt.HMENU, U, I, I, I, H, wt.LPVOID)),
            (u.GetCursorPos, B, (P(wt.POINT),)),
            (u.SetForegroundWindow, B, (H,)),
            (u.PostMessageW, B, (H, U, wt.WPARAM, wt.LPARAM)),
            (u.PostQuitMessage, None, (I,)),
            (u.GetMessageW, I, (P(wt.MSG), H, U, U)),
            (u.TranslateMessage, B, (P(wt.MSG),)),
            (u.DispatchMessageW, LRESULT, (P(wt.MSG),)),
            (s.Shell_NotifyIconW, B, (wt.DWORD, P(NID))),
            (k.GetModuleHandleW, wt.HMODULE, (wt.LPCWSTR,))):
        f.restype, f.argtypes = res, args
    return u, s, k


class WindowsTray:
    """윈도우 알림 영역 아이콘."""

    def __init__(self, app):
        self.app = app
        (self.ctypes, self.wintypes, self.NID,
         self.WNDPROC, self.WNDCLASS) = _win32()
        self.u32, self.shell, self.k32 = _declare(self.ctypes, self.wintypes, self.NID, self.WNDCLASS)
        self.hwnd = None
        self.icon_normal = self.icon_alert = None
        self._proc = self.WNDPROC(self._wndproc)

    def _load(self, path):
        return self.u32.LoadImageW(None, str(path), IMAGE_ICON, 0, 0,
                                   LR_LOADFROMFILE | LR_DEFAULTSIZE)

    def _wndproc(self, hwnd, msg, wp, lp):
        # 여기서 예외가 새면 윈도우가 기본 처리를 못 받아 화면이 깨진다
        try:
            self._handle(msg, wp, lp)
        except Exception as exc:
            store.log(f"트레이 오류 — {exc!r}")
        return self.u32.DefWindowProcW(hwnd, msg, wp, lp)

    def _handle(self, msg, wp, lp):
        if msg == MSG_ICON:
            if lp in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                self.app.open_window()
            elif lp == WM_RBUTTONUP:
                self._menu()
        elif msg == WM_COMMAND:
            cid = wp & 0xFFFF
            if cid == ID_OPEN:
                self.app.open_window()
            elif cid == ID_SCAN:
                self.app.scan_now()
            elif cid == ID_WATCH:
                self.app.toggle_watch()
            elif cid == ID_QUIT:
                self.app.quit()
        elif msg == WM_DESTROY:
            self.u32.PostQuitMessage(0)

    def _menu(self):
        m = self.u32.CreatePopupMenu()
        self.u32.AppendMenuW(m, MF_STRING, ID_OPEN, _("SkillGuard 열기"))
        self.u32.AppendMenuW(m, MF_STRING, ID_SCAN, _("지금 검사"))
        self.u32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        self.u32.AppendMenuW(m, MF_STRING, ID_WATCH,
                             _("감시 끄기") if self.app.watching else _("감시 켜기"))
        self.u32.AppendMenuW(m, MF_SEPARATOR, 0, None)
        self.u32.AppendMenuW(m, MF_STRING, ID_QUIT, _("종료"))
        pt = self.wintypes.POINT()
        self.u32.GetCursorPos(self.ctypes.byref(pt))
        self.u32.SetForegroundWindow(self.hwnd)      # 메뉴가 바로 닫히는 것 방지
        cid = self.u32.TrackPopupMenu(m, TPM_RIGHTBUTTON | TPM_RETURNCMD,
                                      pt.x, pt.y, 0, self.hwnd, None)
        self.u32.DestroyMenu(m)
        self.u32.PostMessageW(self.hwnd, 0, 0, 0)    # 다음에 메뉴가 바로 열리게 하는 관례
        if cid:
            self.u32.PostMessageW(self.hwnd, WM_COMMAND, cid, 0)

    def _nid(self, flags, tip="", info="", title=""):
        n = self.NID()
        n.cbSize = self.ctypes.sizeof(self.NID)
        n.hWnd = self.hwnd
        n.uID = 1
        n.uFlags = flags
        n.uCallbackMessage = MSG_ICON
        n.hIcon = self.icon_alert if (self.app.alerting and self.icon_alert) else self.icon_normal
        n.szTip = tip[:127]
        n.szInfo = info[:255]
        n.szInfoTitle = title[:63]
        n.dwInfoFlags = 1
        return n

    def start(self):
        cls = self.ctypes.create_unicode_buffer("SkillGuardTray")
        hinst = self.k32.GetModuleHandleW(None)
        w = self.WNDCLASS()
        w.lpfnWndProc = self._proc
        w.hInstance = hinst
        w.lpszClassName = cls.value
        if not self.u32.RegisterClassW(self.ctypes.byref(w)):
            raise OSError("RegisterClassW 실패")
        self.hwnd = self.u32.CreateWindowExW(0, cls.value, cls.value, 0, 0, 0, 0, 0,
                                             None, None, hinst, None)
        if not self.hwnd:
            raise OSError("CreateWindowExW 실패")
        self.icon_normal = self._load(ICON)
        self.icon_alert = self._load(ICON_ALERT)
        self.shell.Shell_NotifyIconW(NIM_ADD, self.ctypes.byref(
            self._nid(NIF_MESSAGE | NIF_ICON | NIF_TIP, tip="SkillGuard — 지키는 중")))

    def tip(self, text):
        try:
            self.shell.Shell_NotifyIconW(NIM_MODIFY, self.ctypes.byref(
                self._nid(NIF_ICON | NIF_TIP, tip=text)))
        except Exception:
            pass

    def notify(self, title, text):
        try:
            self.shell.Shell_NotifyIconW(NIM_MODIFY, self.ctypes.byref(
                self._nid(NIF_ICON | NIF_INFO | NIF_TIP, tip="SkillGuard",
                          info=text, title=title)))
        except Exception:
            pass

    def loop(self):
        msg = self.wintypes.MSG()
        c = self.ctypes
        while self.u32.GetMessageW(c.byref(msg), None, 0, 0) > 0:
            self.u32.TranslateMessage(c.byref(msg))
            self.u32.DispatchMessageW(c.byref(msg))

    def stop(self):
        try:
            self.shell.Shell_NotifyIconW(NIM_DELETE, self.ctypes.byref(self._nid(0)))
            self.u32.DestroyWindow(self.hwnd)
        except Exception:
            pass


class FallbackWindow:
    """트레이를 못 쓰는 환경(또는 윈도우가 아닌 곳)에서 쓰는 작은 창.

    조용히 죽는 것보다 창이라도 떠 있는 편이 낫다."""

    def __init__(self, app):
        self.app = app
        self.root = None

    def start(self):
        import tkinter as tk
        from tkinter import ttk
        self.root = tk.Tk()
        self.root.title("SkillGuard")
        self.root.geometry("320x150")
        self.root.attributes("-topmost", False)
        f = ttk.Frame(self.root, padding=14)
        f.pack(fill="both", expand=True)
        self.var = tk.StringVar(value=_("지키는 중"))
        ttk.Label(f, textvariable=self.var, font=("Malgun Gothic", 11, "bold")).pack(anchor="w")
        ttk.Label(f, text=_("이 창을 닫으면 감시도 멈춥니다."),
                  foreground="#6B778C").pack(anchor="w", pady=(4, 12))
        row = ttk.Frame(f); row.pack(fill="x")
        ttk.Button(row, text=_("SkillGuard 열기"), command=self.app.open_window).pack(side="left")
        ttk.Button(row, text=_("지금 검사"), command=self.app.scan_now).pack(side="left", padx=6)
        ttk.Button(row, text=_("종료"), command=self.app.quit).pack(side="right")
        self.root.protocol("WM_DELETE_WINDOW", self.app.quit)

    def tip(self, text):
        try:
            self.var.set(text)
        except Exception:
            pass

    def notify(self, title, text):
        self.tip(f"{title} — {text}")
        try:
            self.root.bell()
        except Exception:
            pass

    def loop(self):
        self.root.mainloop()

    def stop(self):
        try:
            self.root.destroy()
        except Exception:
            pass


class TrayApp:
    """트레이 + 실시간 감시 + 웹 화면을 하나로 묶는다."""

    # 알림 정책 — 이게 기능 자체보다 중요하다.
    # 제조사 기본에서 나오는 탐지까지 알리면 하루 만에 꺼 버린다.
    NOTIFY_VERDICTS = {"사용 금지", "확인 후 사용"}
    MAX_PER_HOUR = 6

    def __init__(self, conf=None):
        self.conf = conf or store.load_conf()
        self.watching = True
        self.alerting = False
        self.url = ""
        self.httpd = None
        self.watcher = None
        self.ui = None
        self._seen = set()
        self._sent = []
        self._running = True

    # ── 메뉴에서 부르는 것들 ────────────────────────────────
    def open_window(self):
        import webbrowser
        if self.url:
            try:
                from .applaunch import open_app
                open_app(self.url)
            except Exception:
                pass

    def scan_now(self):
        from .server import run_scan
        threading.Thread(target=run_scan, args=(None, False), daemon=True).start()
        self.open_window()

    def toggle_watch(self):
        self.watching = not self.watching
        if self.watcher:
            try:
                self.watcher.start() if self.watching else self.watcher.stop()
            except Exception:
                pass
        self.ui.tip("SkillGuard — " + (_("지키는 중") if self.watching else _("감시 꺼짐")))

    def quit(self):
        self._running = False
        try:
            if self.watcher:
                self.watcher.stop()
        except Exception:
            pass
        if self.ui:
            self.ui.stop()
        os._exit(0)

    # ── 감시가 뭔가 찾았을 때 ──────────────────────────────
    def _on_alert(self, res, why):
        if res.verdict not in self.NOTIFY_VERDICTS:
            return
        if getattr(res, "origin_tag", "user") == "vendor":
            return                                   # 제조사 기본은 알리지 않는다
        key = (str(res.target), res.score)
        if key in self._seen:
            return                                   # 같은 것을 두 번 알리지 않는다
        now = time.time()
        self._sent = [t for t in self._sent if now - t < 3600]
        if len(self._sent) >= self.MAX_PER_HOUR:
            return                                   # 알림 폭주 방지
        self._seen.add(key)
        self._sent.append(now)
        self.alerting = True
        self.ui.notify(f"SkillGuard — {_('위험 요소 있음') if res.verdict == '확인 후 사용' else _(res.verdict)}",
                       f"{res.target.name}\n{why[:120]}")

    # ── 위험 정보 갱신 ──────────────────────────────────────
    def _feed_loop(self):
        """상주하는 동안 하루 한 번 새 위험 정보를 확인한다.

        작업 스케줄러에 따로 등록할 필요가 없다 — 켜져 있으면 알아서 한다.
        위험 정보(데이터)는 해시를 확인한 뒤 자동으로 반영하고,
        프로그램 새 버전은 알리기만 한다. 코드를 자동으로 받아 실행하는 것이
        바로 이 도구가 잡아내려는 공격 경로이기 때문이다.
        """
        time.sleep(60)                       # 시작을 느리게 만들지 않는다
        while self._running:
            base = (self.conf.get("feed_url") or "").strip()
            if base:
                try:
                    from . import feed as F
                    info = F.check(base)
                    if info.get("newer"):
                        done, msg = F.apply(base)
                        if done and self.ui:
                            self.ui.notify("SkillGuard — 위험 정보 갱신",
                                           f"{info['count']}건으로 갱신했습니다.")
                    # 확인 결과를 남겨 둔다. 풍선 알림은 한 번 뜨고 사라지므로,
                    # 창을 열었을 때도 보이려면 어딘가 적혀 있어야 한다.
                    F._save_state(dict(F.state(),
                                       app_newer=bool(info.get("app_newer")),
                                       app_latest=info.get("app_version", ""),
                                       app_url=info.get("app_url", ""),
                                       checked_at=time.strftime("%Y-%m-%d %H:%M")))
                    if info.get("app_newer") and self.ui:
                        self.ui.notify(
                            "SkillGuard — 새 버전이 있습니다",
                            f"{info['app_version']} — 지금 폴더를 통째로 지우고 새로 푸세요. "
                            "덮어쓰면 변조되거나 끼어든 파일이 남을 수 있습니다.")
                except Exception as exc:
                    store.log(f"위험 정보 확인 실패 — {exc!r}")
            for _i in range(24 * 60):        # 24시간. 1분씩 끊어 종료에 바로 반응한다
                if not self._running:
                    return
                time.sleep(60)

    # ── 시작 ────────────────────────────────────────────────
    def run(self):
        from .server import serve
        from .watcher import Watcher

        self.httpd, self.url = serve(self.conf, open_browser=True)

        try:
            self.watcher = Watcher(on_alert=self._on_alert)
            self.watcher.start()
        except Exception:
            self.watcher = None

        if sys.platform == "win32":
            try:
                self.ui = WindowsTray(self)
                self.ui.start()
            except Exception as exc:
                store.log(f"트레이 실패, 창으로 대체 — {exc!r}")
                self.ui = FallbackWindow(self)
                self.ui.start()
        else:
            self.ui = FallbackWindow(self)
            self.ui.start()

        threading.Thread(target=self._feed_loop, daemon=True).start()

        self.ui.tip("SkillGuard — " + _("지키는 중"))
        self.ui.loop()
        return 0
