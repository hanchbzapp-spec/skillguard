# -*- coding: utf-8 -*-
"""SkillGuard 대시보드 (tkinter, 추가 설치 불필요)."""
import os
import queue
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

import tkinter as tk
from tkinter import filedialog, messagebox, ttk

from . import store, targets
from .i18n import set_lang, t as T, tf, lang
from .engine import scan_path
from .provenance import collect as collect_origin
from .report import sort_findings, to_html
from .rules import SEV_KO
from .watcher import Watcher
from . import __version__

VERDICT_TAG = {"사용 금지": "bad", "확인 후 사용": "warn", "검토 권장": "note", "이상 없음": "ok"}


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        store.ensure()
        self.title(tf("SkillGuard {ver} — AI 스킬·MCP 검사", ver=__version__))
        self.geometry("1020x660")
        self.minsize(820, 520)
        self.conf = store.load_conf()
        self.results = []
        self.events = queue.Queue()
        self.watcher = Watcher(on_event=self._push_event, on_alert=self._push_alert)
        self._busy = False
        self._build()
        self.after(300, self._drain)
        self.protocol("WM_DELETE_WINDOW", self._on_close)
        if "--watch" in sys.argv:
            self.after(600, self.toggle_watch)
        dropped = [a for a in sys.argv[1:] if not a.startswith("-") and Path(a).exists()]
        if dropped:
            self.after(400, lambda: [self._scan_one(Path(d)) for d in dropped])

    # ───────── 화면 ─────────
    def _build(self):
        style = ttk.Style(self)
        try:
            style.theme_use("vista")
        except tk.TclError:
            pass
        style.configure("Treeview", rowheight=24)

        top = ttk.Frame(self, padding=(12, 10))
        top.pack(fill="x")
        self.status = tk.StringVar(value=T("실시간 감시 꺼짐"))
        self.dot = tk.Canvas(top, width=14, height=14, highlightthickness=0)
        self.dot.pack(side="left")
        self._dot(False)
        ttk.Label(top, textvariable=self.status, font=("Malgun Gothic", 11, "bold")).pack(side="left", padx=8)
        self.watch_btn = ttk.Button(top, text=T("감시 시작"), command=self.toggle_watch, width=12)
        self.watch_btn.pack(side="right")
        self.stat = tk.StringVar(value="")
        ttk.Label(top, textvariable=self.stat, foreground="#6b778c").pack(side="right", padx=12)

        bar = ttk.Frame(self, padding=(12, 0, 12, 10))
        bar.pack(fill="x")
        for text, cmd in [
            ("폴더 검사", self.scan_folder),
            ("파일 검사", self.scan_file),
            ("현재 상태 승인", self.approve),
        ]:
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=(0, 6))

        # 검사가 끝나면 이 버튼이 깜빡인다. ttk 버튼은 윈도우 테마에서 색이
        # 먹지 않으므로 이 버튼만 tk.Button 으로 둔다.
        self.report_btn = tk.Button(bar, text=T("HTML 보고서"), command=self.open_report,
                                    font=("Malgun Gothic", 9), relief="raised", bd=1,
                                    padx=10, pady=3, cursor="hand2")
        self.report_btn.pack(side="left", padx=(0, 6))
        self._btn_bg = self.report_btn.cget("background")
        self._btn_fg = self.report_btn.cget("foreground")
        self._blink_job = None
        self._blink_left = 0

        for text, cmd in [
            ("격리함", self.open_quarantine),
            ("제보 만들기", self.open_share),
            ("검사 폴더", self.open_roots),
            ("바로가기", self.open_shortcut),
            ("진단", self.open_diagnose),
            ("설정", self.open_settings),
        ]:
            ttk.Button(bar, text=text, command=cmd).pack(side="left", padx=(0, 6))

        catwrap = ttk.Frame(self, padding=(12, 0, 12, 8))
        catwrap.pack(fill="x")
        ttk.Label(catwrap, text=T("검사"), font=("Malgun Gothic", 9, "bold")).pack(side="left", padx=(0, 8))
        self.cat_btns = {}
        self.cat_vars = {}
        all_var = tk.StringVar(value=T("이 PC 전체"))
        self.cat_vars["__all__"] = all_var
        b = ttk.Button(catwrap, textvariable=all_var, width=14,
                       command=lambda: self.scan_group(None))
        b.pack(side="left", padx=(0, 10))
        self.cat_btns["__all__"] = b
        ttk.Separator(catwrap, orient="vertical").pack(side="left", fill="y", padx=(0, 10))
        for gid, name, _ in targets.GROUPS:
            v = tk.StringVar(value=T(name))
            self.cat_vars[gid] = v
            btn = ttk.Button(catwrap, textvariable=v,
                             command=lambda g=gid: self.scan_group(g))
            btn.pack(side="left", padx=(0, 5))
            self.cat_btns[gid] = btn
        ttk.Button(catwrap, text=T("개수 새로고침"), command=self.refresh_counts).pack(side="right")
        self.after(900, self.refresh_counts)

        # 진척도 — 드라이브 전체 검사처럼 오래 걸리는 작업에만 보인다.
        self.progwrap = ttk.Frame(self, padding=(12, 0, 12, 8))
        self.prog = ttk.Progressbar(self.progwrap, mode="indeterminate", length=240)
        self.prog.pack(side="left")
        self.prog_txt = tk.StringVar(value="")
        ttk.Label(self.progwrap, textvariable=self.prog_txt,
                  foreground="#42526e").pack(side="left", padx=10)
        self.prog_where = tk.StringVar(value="")
        ttk.Label(self.progwrap, textvariable=self.prog_where, foreground="#8993a4",
                  font=("Consolas", 8)).pack(side="left", padx=4)
        ttk.Button(self.progwrap, text=T("중지"), command=self.stop_scan,
                   width=8).pack(side="right")
        self._stop = False
        self.progwrap.pack(fill="x")
        self.progwrap.pack_forget()          # 평소에는 숨겨 둔다

        pane = ttk.PanedWindow(self, orient="vertical")
        self._pane = pane
        pane.pack(fill="both", expand=True, padx=12, pady=(0, 10))

        tf = ttk.Frame(pane)
        cols = ("origin", "verdict", "who", "crit", "high", "score", "note")
        self.tree = ttk.Treeview(tf, columns=cols, show="tree headings", height=12)
        self.tree.heading("#0", text=T("대상"))
        self.tree.column("#0", width=360, anchor="w")
        for col, label, w in [("origin", "구분", 120), ("verdict", "판정", 92),
                              ("who", "제작자", 150), ("crit", "치명", 46), ("high", "높음", 46),
                              ("score", "위험도", 56), ("note", "비고", 140)]:
            self.tree.heading(col, text=T(label))
            self.tree.column(col, width=w,
                             anchor="w" if col in ("note", "who", "origin") else "center")
        self.tree.tag_configure("bad", foreground="#bf2600")
        self.tree.tag_configure("warn", foreground="#ff8b00")
        self.tree.tag_configure("note", foreground="#0747a6")
        self.tree.tag_configure("ok", foreground="#006644")
        sb = ttk.Scrollbar(tf, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=sb.set)
        self.tree.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        self.tree.bind("<<TreeviewSelect>>", self._show_detail)
        self.tree.bind("<Double-1>", lambda e: self.quarantine_selected())
        pane.add(tf, weight=3)

        bf = ttk.Frame(pane)
        nb = ttk.Notebook(bf)
        nb.pack(fill="both", expand=True)
        self.detail = tk.Text(nb, wrap="word", font=("Consolas", 9), height=10)
        self.detail.configure(state="disabled")
        nb.add(self.detail, text=T("상세"))
        self.logbox = tk.Text(nb, wrap="none", font=("Consolas", 9), height=10)
        self.logbox.configure(state="disabled")
        nb.add(self.logbox, text="실시간 기록")
        pane.add(bf, weight=2)

        foot = ttk.Frame(self, padding=(12, 0, 12, 8))
        foot.pack(fill="x")
        ttk.Label(foot, foreground="#6b778c", font=("Malgun Gothic", 8),
                  text="정적 검사입니다. 검사 대상 코드를 실행하지 않고, 검사한 파일을 외부로 보내지 않습니다. "
                       "감시 범위는 AI 확장 경로로 한정됩니다.").pack(side="left")

    def _dot(self, on: bool):
        self.dot.delete("all")
        self.dot.create_oval(2, 2, 12, 12, fill="#36b37e" if on else "#c1c7d0", outline="")

    # ───────── 이벤트 ─────────
    def _push_event(self, level, msg):
        self.events.put(("log", level, msg))

    def _push_alert(self, res, why):
        self.events.put(("alert", res, why))

    def _drain(self):
        try:
            while True:
                item = self.events.get_nowait()
                kind = item[0]
                if kind == "log":
                    self._log(item[2], item[1])
                elif kind == "alert":
                    self._alert(item[1], item[2])
                elif kind == "row":
                    self._add_row(item[1], item[2])
                elif kind == "installed_done":
                    self._after_installed(item[1])
                elif kind == "prog_show":
                    self._prog_show(item[1], item[2])
                elif kind == "prog":
                    self._prog_set(item[1], item[2], item[3])
                elif kind == "prog_hide":
                    self._prog_hide()
                elif kind == "blink":
                    self.blink_report(True)
                elif kind == "counts":
                    self._apply_counts(item[1], item[2])
                elif kind == "select_last":
                    kids = self.tree.get_children()
                    if kids:
                        self.tree.selection_set(kids[-1])
                        self.tree.see(kids[-1])
        except queue.Empty:
            pass
        if self.watcher.running:
            up = int(time.time() - (self.watcher.started_at or time.time()))
            self.stat.set(f"검사 {self.watcher.scans}회 · 경고 {self.watcher.alerts}건 · {up//60}분 {up%60}초")
        self.after(500, self._drain)

    def stop_scan(self):
        """진행 중인 검사를 멈춘다. 이미 나온 결과는 그대로 남는다."""
        self._stop = True
        self.prog_txt.set(T("멈추는 중…"))

    def _prog_show(self, mode, total=0):
        self.progwrap.pack(fill="x", before=self._pane)
        if mode == "sweep":
            self.prog.configure(mode="indeterminate", maximum=100)
            self.prog.start(60)
        else:
            self.prog.stop()
            self.prog.configure(mode="determinate", maximum=max(1, total), value=0)

    def _prog_set(self, value, text, where=""):
        try:
            if self.prog.cget("mode") == "determinate":
                self.prog.configure(value=value)
        except tk.TclError:
            pass
        self.prog_txt.set(text)
        self.prog_where.set(where[-70:] if where else "")

    def _prog_hide(self):
        try:
            self.prog.stop()
        except tk.TclError:
            pass
        self.progwrap.pack_forget()
        self.prog_txt.set("")
        self.prog_where.set("")

    def blink_report(self, on=True):
        """검사가 끝났다는 신호. 보고서 버튼을 깜빡이게 한다.

        깜빡임은 10초(20회)면 멈추고, 그 뒤에는 눌러서 볼 때까지
        색만 남겨 둔다. 계속 깜빡이면 거슬리기만 한다."""
        if self._blink_job is not None:
            try:
                self.after_cancel(self._blink_job)
            except tk.TclError:
                pass
            self._blink_job = None
        if not on:
            self._paint_report(False)
            self.report_btn.configure(text=T("HTML 보고서"))
            return
        self._blink_left = 20
        self._blink_step(True)

    def _blink_step(self, lit):
        self._paint_report(lit)
        self.report_btn.configure(text=T("HTML 보고서 ●") if lit else T("HTML 보고서"))
        self._blink_left -= 1
        if self._blink_left <= 0:
            # 깜빡임은 끝. 색은 남겨 둔다.
            self._paint_report(True)
            self.report_btn.configure(text=T("HTML 보고서 ●"))
            self._blink_job = None
            return
        self._blink_job = self.after(500, self._blink_step, not lit)

    def _paint_report(self, lit):
        try:
            if lit:
                self.report_btn.configure(background="#ffab00", foreground="#172b4d",
                                          activebackground="#ffc400")
            else:
                self.report_btn.configure(background=self._btn_bg, foreground=self._btn_fg,
                                          activebackground=self._btn_bg)
        except tk.TclError:
            pass

    def _log(self, msg, level="info"):
        self.logbox.configure(state="normal")
        self.logbox.insert("end", f"[{time.strftime('%H:%M:%S')}] "
                                  f"{'⚠ ' if level == 'alert' else ''}{msg}\n")
        self.logbox.see("end")
        self.logbox.configure(state="disabled")

    def _alert(self, res, why):
        try:
            self.bell()
        except tk.TclError:
            pass
        self._add_row(res, note="실시간 탐지")
        win = tk.Toplevel(self)
        win.title("SkillGuard 경고")
        win.attributes("-topmost", True)
        win.geometry("560x300")
        frm = ttk.Frame(win, padding=16)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text=f"⚠  {T(res.verdict)}", font=("Malgun Gothic", 14, "bold"),
                  foreground="#bf2600").pack(anchor="w")
        ttk.Label(frm, text=str(res.target), wraplength=520, foreground="#6b778c").pack(anchor="w", pady=(4, 8))
        ttk.Label(frm, text=why, wraplength=520).pack(anchor="w")
        box = tk.Text(frm, height=7, wrap="word", font=("Consolas", 9))
        box.pack(fill="both", expand=True, pady=10)
        for f in sort_findings(res)[:8]:
            box.insert("end", f"[{SEV_KO[f.sev]}] {f.msg}\n   {f.where}:{f.line}\n   → {f.advice}\n\n")
        box.configure(state="disabled")
        row = ttk.Frame(frm)
        row.pack(fill="x")
        ttk.Button(row, text=T("격리하기"), command=lambda: (self._quarantine(res.target), win.destroy())).pack(side="right")
        ttk.Button(row, text=T("닫기"), command=win.destroy).pack(side="right", padx=6)

    # ───────── 동작 ─────────
    def toggle_watch(self):
        if self.watcher.running:
            self.watcher.stop()
            self.status.set("실시간 감시 꺼짐")
            self.watch_btn.configure(text=T("감시 시작"))
            self._dot(False)
            self.stat.set("")
        else:
            self.watcher.start()
            self.status.set("실시간 감시 켜짐")
            self.watch_btn.configure(text=T("감시 중지"))
            self._dot(True)

    def _run_bg(self, fn, label):
        if self._busy:
            return
        self._busy = True
        self._log(f"{label} 시작")

        def work():
            try:
                fn()
            except Exception as exc:
                self.events.put(("log", "alert", f"{label} 오류: {exc!r}"))
            finally:
                self._busy = False
                self.events.put(("log", "info", f"{label} 완료"))
        threading.Thread(target=work, daemon=True).start()

    def refresh_counts(self):
        """분류별 대상 개수를 버튼에 표시한다."""
        def work():
            try:
                found = targets.enumerate_targets(self.conf)
            except Exception:
                return
            by = {}
            for _, k in found:
                g = targets.group_of(k)
                by[g] = by.get(g, 0) + 1
            self.events.put(("counts", len(found), by))
        threading.Thread(target=work, daemon=True).start()

    def _apply_counts(self, total, by):
        self.cat_vars["__all__"].set(f'{T("이 PC 전체")} {total}')
        for gid, name, _ in targets.GROUPS:
            n = by.get(gid, 0)
            self.cat_vars[gid].set(f'{T(name)} {n}')
            try:
                self.cat_btns[gid].state(["disabled"] if n == 0 else ["!disabled"])
            except tk.TclError:
                pass

    def scan_group(self, gid=None, deep=None):
        """분류 하나만, 또는 이 PC 전체를 검사한다.

        전체 검사는 드라이브를 통째로 훑는다. 알려진 위치만 보면
        아무 데나 풀어 둔 스킬 폴더는 영영 안 걸리기 때문이다.
        대신 오래 걸리므로 진척도를 보여주고, 언제든 멈출 수 있게 한다."""
        if gid is None and deep is None:
            deep = self._ask_deep()
            if deep is None:
                return
        label = ("이 PC 전체 검사" if gid is None else
                 f"{targets.GROUP_NAME[gid]} 검사")

        def work():
            if gid is None and deep:
                self.events.put(("prog_show", "sweep", 0))
                zone = {"now": ""}
                found = targets.sweep(
                    conf=self.conf,
                    on_zone=lambda name, why, i, n: (
                        zone.__setitem__("now", f"{i}/{n} {name}"),
                        self.events.put(("log", "info", f"[{i}/{n}] {name} — {why}"))),
                    on_progress=lambda w, f, where: self.events.put(
                        ("prog", 0, tf("{zone} · 폴더 {w}곳 · 대상 {f}개 발견",
                                       zone=zone["now"], w=f"{w:,}", f=f), where)),
                    should_stop=lambda: self._stop,
                    skip_system=not self.conf.get("sweep_all", False))
                if targets.sweep.last_note:
                    self.events.put(("log", "info", "검사 경로 — " + targets.sweep.last_note))
                # 알려진 위치도 합친다. 훑기가 놓친 설정 파일이 있을 수 있다.
                known = targets.enumerate_targets(self.conf)
                have = {str(p).lower() for p, _ in found}
                found += [(p, k) for p, k in known if str(p).lower() not in have]
            else:
                found = targets.enumerate_targets(self.conf)
                if gid is not None:
                    found = [(p, k) for p, k in found if targets.group_of(k) == gid]

            self.events.put(("log", "info", f"{label} — 대상 {len(found)}개"))
            self.events.put(("prog_show", "scan", len(found)))
            allow = self.conf.get("allow", {})

            def one(res, i, total):
                self.events.put(("prog", i, tf("검사 {i} / {total}",
                                               i=f"{i:,}", total=f"{total:,}"), str(res.target)))
                self.events.put(("row", res, ""))

            fresh, _stats = targets.scan_many(found, allow,
                                              should_stop=lambda: self._stop, on_one=one)
            if self._stop:
                self.events.put(("log", "alert",
                                 f"사용자가 중지 — {len(fresh)}/{len(found)}개까지 검사했습니다"))
            self.events.put(("prog_hide",))
            self.events.put(("installed_done", fresh))
            if fresh:
                self.events.put(("blink",))

        self.tree.delete(*self.tree.get_children())
        self.results.clear()
        self.blink_report(False)
        self._stop = False
        self._run_bg(work, label)

    def _ask_deep(self):
        """전체 검사 방식을 고르게 한다. 되돌릴 수 없는 선택이 아니라
        그냥 시간 문제이므로, 무엇이 다른지만 알려주고 고르게 한다."""
        win = tk.Toplevel(self)
        win.title("이 PC 전체 검사")
        win.transient(self)
        win.grab_set()
        frm = ttk.Frame(win, padding=16)
        frm.pack(fill="both", expand=True)
        ttk.Label(frm, text="어디까지 찾을까요?",
                  font=("Malgun Gothic", 12, "bold")).pack(anchor="w")
        ttk.Label(frm, justify="left", wraplength=470, foreground="#42526e", text=(
            "\n[드라이브 전체 훑기]  권장\n"
            "  이 PC의 고정 드라이브를 전부 걸어 다니며 스킬·에이전트·플러그인·\n"
            "  MCP 설정 파일을 찾습니다. 아무 폴더에 풀어 둔 것도 걸립니다.\n"
            "  1단계는 파일을 열지 않고 이름만 봅니다. 보통 1~5분.\n"
            "  Windows 폴더와 node_modules 같은 자리는 건너뜁니다.\n\n"
            "[알려진 위치만]  빠름\n"
            "  .claude, .cursor, 확장 폴더, 등록한 작업 폴더만 봅니다. 몇 초.\n\n"
            "둘 다 언제든 [중지] 로 멈출 수 있고, 그때까지 나온 결과는 남습니다.")
                  ).pack(anchor="w")
        out = {"v": None}

        def pick(v):
            out["v"] = v
            win.destroy()
        row = ttk.Frame(frm)
        row.pack(fill="x", pady=(14, 0))
        ttk.Button(row, text="드라이브 전체 훑기", width=22,
                   command=lambda: pick(True)).pack(side="left")
        ttk.Button(row, text="알려진 위치만", width=16,
                   command=lambda: pick(False)).pack(side="left", padx=6)
        ttk.Button(row, text="취소", width=8,
                   command=win.destroy).pack(side="right")
        win.update_idletasks()
        self.wait_window(win)
        return out["v"]

    def scan_installed(self):
        """감시·자동 작업이 부르는 빠른 경로. 묻지 않는다."""
        self.scan_group(None, deep=False)

    def _after_installed(self, fresh):
        changes = store.diff(fresh)
        for path, how in changes:
            if how == "변조":
                self._log(f"승인 이후 변조됨 — {path}", "alert")
        bad = [r for r in fresh if r.verdict == "사용 금지"]
        if bad:
            messagebox.showwarning(
                "SkillGuard",
                f"'사용 금지' 판정 {len(bad)}건을 찾았습니다.\n\n"
                + "\n".join(f"· {r.target.name}" for r in bad[:8])
                + "\n\n목록에서 두 번 누르면 격리할 수 있습니다.")

    def scan_folder(self):
        d = filedialog.askdirectory(title=T("검사할 폴더 선택"))
        if d:
            self._scan_one(Path(d))

    def scan_file(self):
        f = filedialog.askopenfilename(
            title=T("검사할 파일 선택"),
            filetypes=[("검사 가능 파일", "*.zip *.skill *.mcpb *.dxt *.plugin *.vsix *.json *.toml *.md"),
                       ("모든 파일", "*.*")])
        if f:
            self._scan_one(Path(f))

    def _scan_one(self, path: Path):
        def work():
            res = scan_path(path, "사용자 지정", self.conf.get("allow", {}))
            self.events.put(("row", res, ""))
            self.events.put(("select_last",))
            self.events.put(("blink",))
        self.blink_report(False)
        self._run_bg(work, f"검사 — {path.name}")

    def _add_row(self, res, note=""):
        c = res.counts()
        self.results.append(res)
        try:
            origins = collect_origin(res.target, res.kind)
        except Exception:
            origins = []
        if not origins:
            who = "—"
        elif len(origins) == 1:
            who = origins[0].who or T("불명")
        else:
            named = sum(1 for o in origins if o.who)
            who = tf("{n}개 항목 (확인 {named})", n=len(origins), named=named)
        self.tree.insert("", "end", iid=str(len(self.results) - 1), text=str(res.target),
                         values=(T(res.origin_label), T(res.verdict), who, c["critical"], c["high"],
                                 res.score, note),
                         tags=(VERDICT_TAG.get(res.verdict, "ok"),))

    def _selected(self):
        sel = self.tree.selection()
        if not sel:
            return None
        try:
            return self.results[int(sel[0])]
        except (ValueError, IndexError):
            return None

    def _show_detail(self, _evt=None):
        res = self._selected()
        if not res:
            return
        self.detail.configure(state="normal")
        self.detail.delete("1.0", "end")
        from .report import to_text
        self.detail.insert("end", to_text(res))
        self.detail.configure(state="disabled")

    def quarantine_selected(self):
        res = self._selected()
        if res:
            self._quarantine(res.target)

    def _quarantine(self, path: Path):
        if not messagebox.askyesno("격리", f"다음 항목을 격리 폴더로 옮깁니다.\n삭제하지 않습니다.\n\n{path}"):
            return
        try:
            dest = store.quarantine(path)
            store.log(f"수동 격리 {path} → {dest}")
            self._log(f"격리함 — {path.name}")
            messagebox.showinfo("격리 완료", f"옮긴 위치\n{dest}")
        except Exception as exc:
            messagebox.showerror("격리 실패", str(exc))

    def approve(self):
        if not self.results:
            messagebox.showinfo("SkillGuard", "먼저 '이 PC 전체 검사'를 실행하세요.")
            return
        risky = [r for r in self.results if r.verdict == "사용 금지"]
        if risky and not messagebox.askyesno(
                "확인", f"'사용 금지' 판정 {len(risky)}건이 포함돼 있습니다.\n그래도 현재 상태를 승인할까요?"):
            return
        n = store.approve(self.results)
        self._log(f"현재 상태 {n}건을 기준선으로 승인")
        messagebox.showinfo("SkillGuard", f"{n}건을 승인했습니다.\n이후 내용이 바뀌면 변조로 알립니다.")

    def open_report(self):
        if not self.results:
            messagebox.showinfo("SkillGuard", "먼저 검사를 실행하세요.")
            return
        self.blink_report(False)
        out = store.HOME / "reports" / f"report-{time.strftime('%Y%m%d-%H%M%S')}.html"
        to_html(self.results, out)
        webbrowser.open(out.as_uri())

    def open_quarantine(self):
        store.ensure()
        self._open_dir(store.QUAR)

    @staticmethod
    def _open_dir(path: Path):
        try:
            if os.name == "nt":
                os.startfile(str(path))                      # noqa: S606
            elif sys.platform == "darwin":
                subprocess.run(["open", str(path)], check=False)
            else:
                subprocess.run(["xdg-open", str(path)], check=False)
        except Exception:
            messagebox.showinfo("경로", str(path))

    def open_share(self):
        """팀·조직에 보낼 제보를 만든다. 보낼 내용을 먼저 보여주고, 승인해야 저장·전송한다."""
        if not self.results:
            messagebox.showinfo("제보", "먼저 검사를 실행하세요.")
            return
        from . import share as S
        payload = S.build(self.results)
        problems = S.audit(payload)

        win = tk.Toplevel(self)
        win.title("제보 만들기 — 보낼 내용 확인")
        win.geometry("760x600")
        frm = ttk.Frame(win, padding=16)
        frm.pack(fill="both", expand=True)

        ttk.Label(frm, text="보내기 전에 내용을 확인하세요",
                  font=("Malgun Gothic", 12, "bold")).pack(anchor="w")
        ttk.Label(frm, wraplength=710, justify="left", foreground="#44546f",
                  text="아래 글이 보내는 내용 전부입니다. 파일 경로·코드 원문·사용자명·비밀값은 "
                       "담기지 않습니다. 같은 항목인지는 이름과 버전으로만 맞춥니다."
                  ).pack(anchor="w", pady=(4, 10))

        ttk.Label(frm, text="메모 (선택)").pack(anchor="w")
        note = tk.StringVar()
        ttk.Entry(frm, textvariable=note).pack(fill="x", pady=(2, 10))

        box = tk.Text(frm, wrap="word", font=("Consolas", 9))
        box.pack(fill="both", expand=True)
        box.insert("end", S.preview(payload))
        box.configure(state="disabled")

        status = tk.StringVar(
            value=("자체 점검 통과 — 내보내면 안 되는 값이 없습니다" if not problems
                   else "자체 점검에 걸렸습니다: " + "; ".join(problems)))
        ttk.Label(frm, textvariable=status,
                  foreground="#006644" if not problems else "#bf2600",
                  font=("Malgun Gothic", 9, "bold")).pack(anchor="w", pady=(8, 0))

        def rebuild():
            nonlocal payload, problems
            payload = S.build(self.results, note.get())
            problems = S.audit(payload)
            box.configure(state="normal")
            box.delete("1.0", "end")
            box.insert("end", S.preview(payload))
            box.configure(state="disabled")

        def save_file():
            rebuild()
            if problems:
                messagebox.showerror("제보", "자체 점검에 걸려 저장하지 않았습니다.\n"
                                     + "\n".join(problems))
                return
            folder = self.conf.get("share_folder") or str(store.HOME / "reports")
            f = filedialog.asksaveasfilename(
                title="제보 파일 저장", initialdir=folder, defaultextension=".json",
                initialfile=f"skillguard-{S.device_id()}-{time.strftime('%Y%m%d-%H%M%S')}.json",
                filetypes=[("제보 파일", "*.json")])
            if not f:
                return
            S.save(payload, Path(f))
            self._log(f"제보 파일 저장 — {f}")
            messagebox.showinfo("제보",
                                f"저장했습니다.\n{f}\n\n"
                                "이 파일을 팀 공유 폴더에 올리면 집계에 반영됩니다.")
            win.destroy()

        def submit():
            rebuild()
            ep = (self.conf.get("share_endpoint") or "").strip()
            if not ep:
                messagebox.showinfo(
                    "전송 주소 없음",
                    "전송할 주소가 설정돼 있지 않습니다.\n\n"
                    "[설정] 에서 제보 주소(HTTPS)를 넣거나,\n"
                    "[파일로 저장] 해서 공유 폴더에 올리세요.")
                return
            if not messagebox.askyesno("전송", f"아래 주소로 보냅니다.\n\n{ep}\n\n계속할까요?"):
                return
            try:
                res = S.send(payload, ep)
                self._log(f"제보 전송 — {ep} ({res})")
                messagebox.showinfo("전송", f"보냈습니다.\n{res}")
                win.destroy()
            except Exception as exc:
                messagebox.showerror("전송 실패", str(exc))

        row = ttk.Frame(frm)
        row.pack(fill="x", pady=(10, 0))
        ttk.Button(row, text="파일로 저장", command=save_file).pack(side="left")
        ttk.Button(row, text="주소로 전송", command=submit).pack(side="left", padx=6)
        ttk.Button(row, text="취소", command=win.destroy).pack(side="right")

    def open_roots(self):
        """작업 폴더 등록 — 그 안의 .claude / .cursor 까지 검사·감시한다."""
        win = tk.Toplevel(self)
        win.title("검사할 작업 폴더 고르기")
        win.geometry("720x580")
        win.minsize(620, 480)
        frm = ttk.Frame(win, padding=16)
        frm.pack(fill="both", expand=True)

        ttk.Label(frm, text="어떤 폴더를 넣어야 하나요?",
                  font=("Malgun Gothic", 12, "bold")).pack(anchor="w")

        guide = tk.Text(frm, height=11, wrap="word", font=("Malgun Gothic", 9),
                        relief="flat", background="#f4f5f7", padx=12, pady=10)
        guide.pack(fill="x", pady=(8, 12))
        guide.insert("end", "평소 AI(Claude·Cursor·Copilot 등)로 작업하는 폴더를 넣으세요.\n"
                            "그 안에 숨어 있는 스킬·에이전트·커맨드·규칙·MCP 설정까지 찾아서 검사합니다.\n\n")
        guide.insert("end", "넣으면 좋은 폴더\n", "good")
        guide.insert("end",
                     "   · 코드 저장소 폴더        예) C:\\Users\\내이름\\projects\\our-service\n"
                     "   · 문서·자료 작업 폴더      예) 바탕화면\\업무자료\n"
                     "   · 회사 Git 작업 폴더\n"
                     "   → 폴더 안에 .claude, .cursor, CLAUDE.md 가 있으면 작업 폴더가 맞습니다\n\n")
        guide.insert("end", "넣지 마세요\n", "bad")
        guide.insert("end",
                     "   · C:\\ 나 사용자 폴더 전체  — 너무 느려지고 쓸데없는 결과가 쏟아집니다\n"
                     "   · 다운로드 폴더           — 받은 파일은 이 창에 끌어다 놓으면 바로 검사됩니다\n"
                     "   · Program Files, Windows  — 시스템 폴더라 볼 필요 없습니다\n")
        guide.tag_configure("good", foreground="#006644", font=("Malgun Gothic", 9, "bold"))
        guide.tag_configure("bad", foreground="#bf2600", font=("Malgun Gothic", 9, "bold"))
        guide.configure(state="disabled")

        ttk.Label(frm, text=T("등록된 폴더"), font=("Malgun Gothic", 10, "bold")).pack(anchor="w")
        box = ttk.Frame(frm)
        box.pack(fill="both", expand=True, pady=(4, 0))
        lb = tk.Listbox(box, height=7)
        sb = ttk.Scrollbar(box, orient="vertical", command=lb.yview)
        lb.configure(yscrollcommand=sb.set)
        lb.pack(side="left", fill="both", expand=True)
        sb.pack(side="right", fill="y")
        for r in self.conf.get("project_roots") or []:
            lb.insert("end", r)
        if not lb.size():
            lb.insert("end", "  (아직 없음 — 아래 [자동으로 찾기] 를 먼저 눌러 보세요)")

        cnt = tk.StringVar()

        def refresh():
            try:
                cnt.set(f"지금 설정으로 찾는 검사 대상 {len(targets.enumerate_targets(self.conf))}개")
            except Exception:
                cnt.set("")
        refresh()
        ttk.Label(frm, textvariable=cnt, foreground="#0747a6",
                  font=("Malgun Gothic", 9, "bold")).pack(anchor="w", pady=(8, 0))

        def redraw():
            lb.delete(0, "end")
            cur = self.conf.get("project_roots") or []
            for r in cur:
                lb.insert("end", r)
            if not cur:
                lb.insert("end", "  (아직 없음 — 아래 [자동으로 찾기] 를 먼저 눌러 보세요)")
            refresh()

        def register(paths):
            cur = list(self.conf.get("project_roots") or [])
            added = 0
            for d in paths:
                d = str(d)
                if d not in cur:
                    cur.append(d)
                    added += 1
            if added:
                self.conf["project_roots"] = cur
                store.save_conf(self.conf)
                redraw()
                self.refresh_counts()
                self._log(f"검사 폴더 {added}곳 추가")
            return added

        def auto():
            try:
                found = targets.suggest_roots()
            except Exception as exc:
                messagebox.showerror("자동으로 찾기", f"실패했습니다.\n{exc!r}")
                return
            if not found:
                messagebox.showinfo(
                    "자동으로 찾기",
                    "작업 폴더를 찾지 못했습니다.\n\n"
                    "바탕화면·문서·source·repos 같은 흔한 자리만 훑어봅니다.\n"
                    "다른 곳에 있다면 [직접 고르기] 로 넣어 주세요.")
                return
            pick = tk.Toplevel(win)
            pick.title("찾은 폴더")
            pick.geometry("640x420")
            pf = ttk.Frame(pick, padding=14)
            pf.pack(fill="both", expand=True)
            ttk.Label(pf, wraplength=600, justify="left",
                      text=f"작업 폴더로 보이는 곳 {len(found)}곳을 찾았습니다.\n"
                           "넣을 것만 체크하고 [선택한 폴더 등록] 을 누르세요.").pack(anchor="w")
            canvas = tk.Canvas(pf, highlightthickness=0)
            inner = ttk.Frame(canvas)
            vs = ttk.Scrollbar(pf, orient="vertical", command=canvas.yview)
            canvas.configure(yscrollcommand=vs.set)
            canvas.pack(side="left", fill="both", expand=True, pady=(10, 0))
            vs.pack(side="right", fill="y", pady=(10, 0))
            canvas.create_window((0, 0), window=inner, anchor="nw")
            inner.bind("<Configure>",
                       lambda e: canvas.configure(scrollregion=canvas.bbox("all")))
            vars_ = []
            cur = set(self.conf.get("project_roots") or [])
            for d in found:
                v = tk.BooleanVar(value=str(d) not in cur)
                mark = "  (이미 등록됨)" if str(d) in cur else ""
                ttk.Checkbutton(inner, variable=v, text=f"{d}{mark}").pack(anchor="w", pady=1)
                vars_.append((v, d))

            def confirm():
                chosen = [d for v, d in vars_ if v.get()]
                n = register(chosen)
                pick.destroy()
                messagebox.showinfo("등록", f"{n}곳을 등록했습니다." if n else "새로 등록된 폴더가 없습니다.")
            br = ttk.Frame(pick, padding=(14, 0, 14, 12))
            br.pack(fill="x")
            ttk.Button(br, text=T("선택한 폴더 등록"), command=confirm).pack(side="right")
            ttk.Button(br, text="취소", command=pick.destroy).pack(side="right", padx=6)

        def manual():
            d = filedialog.askdirectory(
                title="평소 AI로 작업하는 폴더를 고르세요 (.claude / .cursor / CLAUDE.md 가 있는 곳)")
            if not d:
                return
            low = d.replace("\\", "/").lower()
            if low.rstrip("/").count("/") <= 1 or low.rstrip("/").endswith((":/users", "/downloads", "/다운로드")):
                if not messagebox.askyesno(
                        "확인",
                        f"{d}\n\n이 폴더는 범위가 너무 넓거나 권장하지 않는 위치입니다.\n"
                        "검사가 아주 느려질 수 있습니다.\n\n그래도 등록할까요?"):
                    return
            register([d])

        def remove():
            sel = lb.curselection()
            if not sel:
                return
            val = lb.get(sel[0])
            if val.strip().startswith("("):
                return
            self.conf["project_roots"] = [
                x for x in (self.conf.get("project_roots") or []) if x != val]
            store.save_conf(self.conf)
            redraw()
            self._log(f"검사 폴더 제거 — {val}")

        row = ttk.Frame(frm)
        row.pack(fill="x", pady=(12, 0))
        ttk.Button(row, text=T("자동으로 찾기"), command=auto).pack(side="left")
        ttk.Button(row, text=T("직접 고르기"), command=manual).pack(side="left", padx=6)
        ttk.Button(row, text=T("선택 제거"), command=remove).pack(side="left")
        ttk.Button(row, text=T("닫기"), command=win.destroy).pack(side="right")
        ttk.Label(frm, foreground="#6b778c", font=("Malgun Gothic", 8),
                  text="감시 중이면 중지했다가 다시 시작해야 새 폴더에 적용됩니다."
                  ).pack(anchor="w", pady=(6, 0))

    def open_diagnose(self):
        import platform
        win = tk.Toplevel(self)
        win.title("진단")
        win.geometry("660x430")
        frm = ttk.Frame(win, padding=14)
        frm.pack(fill="both", expand=True)
        box = tk.Text(frm, wrap="word", font=("Consolas", 9))
        box.pack(fill="both", expand=True)

        here = Path(sys.argv[0]).resolve().parent if sys.argv and sys.argv[0] else Path.cwd()
        lines = ["[실행 환경]",
                 f"  Python      {sys.version.split()[0]}  ({'번들' if 'python' in sys.executable.lower() else sys.executable})",
                 f"  운영체제     {platform.system()} {platform.release()}",
                 f"  프로그램 위치 {here}",
                 f"  기록 위치    {store.HOME}",
                 ""]
        try:
            import tkinter as _tk
            lines.append(f"[화면 라이브러리]  정상 — Tk {_tk.TkVersion}")
        except Exception as exc:
            lines.append(f"[화면 라이브러리]  실패 — {exc!r}")
        lines.append("")

        lines.append("[감시 상태]")
        lines.append(f"  {'켜짐' if self.watcher.running else '꺼짐'}"
                     + (f" · 검사 {self.watcher.scans}회 · 경고 {self.watcher.alerts}건"
                        if self.watcher.running else ""))
        lines.append("")

        lines.append("[검사 대상]")
        try:
            found = targets.enumerate_targets(self.conf)
            lines.append(f"  모두 {len(found)}개")
            by = {}
            for _, k in found:
                by[k] = by.get(k, 0) + 1
            for k, n in sorted(by.items()):
                lines.append(f"    {k:14} {n}개")
            lines.append("")
            roots = self.conf.get("project_roots") or []
            lines.append(f"[등록된 작업 폴더]  {len(roots)}곳")
            for r in roots:
                lines.append(f"  {r}")
            if not roots:
                lines.append("  없음 — [검사 폴더] 에서 실제 작업 폴더를 추가하세요")
            lines.append("")
            lines.append("[감시 경로]")
            for r in targets.watch_roots(self.conf):
                lines.append(f"  {r}")
        except Exception as exc:
            lines.append(f"  확인 실패 — {exc!r}")

        base = store.load_baseline()
        lines += ["", "[승인 기록]", f"  {len(base)}건 승인됨" if base
                  else "  없음 — [이 PC 전체 검사] 후 [현재 상태 승인] 을 누르세요"]

        box.insert("end", "\n".join(lines))
        box.configure(state="disabled")
        ttk.Button(frm, text=T("닫기"), command=win.destroy).pack(anchor="e", pady=(8, 0))

    def open_shortcut(self):
        here = Path(sys.argv[0]).resolve().parent if sys.argv and sys.argv[0] else Path.cwd()
        launcher = here / "SkillGuard.cmd"
        if os.name != "nt":
            messagebox.showinfo("바로가기", "윈도우에서만 쓸 수 있습니다.")
            return
        if not launcher.is_file():
            messagebox.showerror("바로가기", f"실행 파일을 찾지 못했습니다.\n{launcher}")
            return
        if not messagebox.askyesno(
                "바로가기",
                "바탕화면 바로가기와 로그인 자동 실행을 등록합니다.\n"
                "이미 있으면 덮어씁니다.\n\n계속할까요?"):
            return
        ps = (
            "$w=New-Object -ComObject WScript.Shell;"
            f"$d=$w.CreateShortcut([Environment]::GetFolderPath('Desktop')+'\\SkillGuard.lnk');"
            f"$d.TargetPath='{launcher}';$d.WorkingDirectory='{here}';$d.WindowStyle=7;$d.Save();"
            f"$s=$w.CreateShortcut([Environment]::GetFolderPath('Startup')+'\\SkillGuard.lnk');"
            f"$s.TargetPath='{launcher}';$s.Arguments='--watch';"
            f"$s.WorkingDirectory='{here}';$s.WindowStyle=7;$s.Save()")
        try:
            r = subprocess.run(["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass",
                                "-Command", ps], capture_output=True, text=True, timeout=30)
            if r.returncode == 0:
                self._log("바탕화면 바로가기와 자동 실행 등록 완료")
                messagebox.showinfo("바로가기",
                                    "등록했습니다.\n\n"
                                    "  바탕화면    SkillGuard\n"
                                    "  자동 실행   로그인할 때 감시 시작\n\n"
                                    "해제하려면 바탕화면과 시작프로그램 폴더에서 바로가기를 지우세요.")
            else:
                messagebox.showerror("바로가기", f"실패했습니다.\n{(r.stderr or '').strip()[:300]}")
        except Exception as exc:
            messagebox.showerror("바로가기", f"실패했습니다.\n{exc!r}")

    def open_settings(self):
        win = tk.Toplevel(self)
        win.title("설정")
        win.geometry("420x260")
        frm = ttk.Frame(win, padding=16)
        frm.pack(fill="both", expand=True)

        ttk.Label(frm, text="감시 주기(초)").grid(row=0, column=0, sticky="w", pady=6)
        iv = tk.StringVar(value=str(self.conf.get("watch_interval_sec", 5)))
        ttk.Spinbox(frm, from_=2, to=600, textvariable=iv, width=8).grid(row=0, column=1, sticky="w")

        ttk.Label(frm, text="알림 최소 등급").grid(row=1, column=0, sticky="w", pady=6)
        sv = tk.StringVar(value=self.conf.get("notify_min_severity", "high"))
        ttk.Combobox(frm, textvariable=sv, width=10, state="readonly",
                     values=["critical", "high", "medium", "low"]).grid(row=1, column=1, sticky="w")

        av = tk.BooleanVar(value=bool(self.conf.get("auto_quarantine", False)))
        ttk.Checkbutton(frm, text="'사용 금지' 판정 시 자동 격리", variable=av).grid(
            row=2, column=0, columnspan=2, sticky="w", pady=6)

        ttk.Separator(frm, orient="horizontal").grid(row=3, column=0, columnspan=2,
                                                     sticky="ew", pady=10)
        ttk.Label(frm, text="제보 주소 (HTTPS)").grid(row=4, column=0, sticky="w", pady=4)
        ev = tk.StringVar(value=self.conf.get("share_endpoint", ""))
        ttk.Entry(frm, textvariable=ev, width=30).grid(row=4, column=1, sticky="w")
        ttk.Label(frm, foreground="#6b778c", wraplength=380, font=("Malgun Gothic", 8),
                  text="비워 두면 전송하지 않습니다. 제보는 [제보 만들기] 에서 "
                       "내용을 확인한 뒤에만 나갑니다. 자동 전송은 없습니다."
                  ).grid(row=5, column=0, columnspan=2, sticky="w")
        ttk.Label(frm, foreground="#6b778c", wraplength=380, font=("Malgun Gothic", 8),
                  text=f"설정·기록 위치\n{store.HOME}").grid(row=6, column=0, columnspan=2,
                                                        sticky="w", pady=10)

        def save():
            self.conf["watch_interval_sec"] = int(iv.get() or 5)
            self.conf["notify_min_severity"] = sv.get()
            self.conf["auto_quarantine"] = bool(av.get())
            ep = ev.get().strip()
            if ep and not ep.lower().startswith("https://"):
                messagebox.showerror("설정", "제보 주소는 https:// 로 시작해야 합니다.")
                return
            self.conf["share_endpoint"] = ep
            store.save_conf(self.conf)
            self._log("설정 저장 — 감시를 다시 시작하면 적용됩니다")
            win.destroy()
        ttk.Button(frm, text="저장", command=save).grid(row=7, column=1, sticky="e")

    def _on_close(self):
        if self.watcher.running:
            self.watcher.stop()
        self.destroy()


def main():
    App().mainloop()


if __name__ == "__main__":
    main()
