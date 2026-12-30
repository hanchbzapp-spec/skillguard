# -*- coding: utf-8 -*-
"""명령줄 인터페이스."""
import argparse
import json
import sys
import time
from pathlib import Path

from . import __version__, store, targets
from .engine import scan_path
from .report import to_html, to_text, verdict_word


def _results_json(results):
    return [{
        "target": str(r.target), "kind": r.kind, "verdict": r.verdict,
        "score": r.score, "fingerprint": r.fingerprint,
        "files_scanned": r.files_scanned, "counts": r.counts(),
        "findings": [{
            "rule": f.rule_id, "category": f.cat, "severity": f.sev,
            "message": f.msg, "advice": f.advice, "reference": f.ref,
            "where": f.where, "line": f.line, "excerpt": f.excerpt,
        } for f in r.findings],
        "gaps": r.gaps,
    } for r in results]


def _fatal(what: str) -> None:
    """창 없이(pythonw) 떠 있을 때도 오류가 반드시 눈에 띄게 한다.
    콘솔이 없으면 아무 데도 안 보이고, 그러면 사용자는
    '아무 일도 안 일어났다' 고만 느낀다. 실제로 그런 적이 있다."""
    from . import store as _s
    import traceback
    tb = traceback.format_exc()
    try:
        _s.ensure()
        (_s.HOME / "start-error.log").write_text(f"{what}\n\n{tb}", "utf-8")
    except Exception:
        pass
    try:
        import tkinter as tk
        from tkinter import messagebox
        r = tk.Tk(); r.withdraw()
        messagebox.showerror("SkillGuard",
                             f"{what}\n\n{tb.strip().splitlines()[-1]}\n\n"
                             f"자세한 내용: {_s.HOME / 'start-error.log'}")
        r.destroy()
    except Exception:
        print(what); print(tb)


def _nag(info, base) -> None:
    """예약 실행은 창이 없으므로 알림창으로 알린다.
    받을지 말지는 사람이 정한다 — 자동으로 받지 않는다."""
    try:
        import tkinter as tk
        from tkinter import messagebox
        r = tk.Tk(); r.withdraw(); r.attributes("-topmost", True)
        go = messagebox.askyesno(
            "SkillGuard",
            f"새 위험 정보가 올라왔습니다.\n\n"
            f"  사이트  {info['feed_version']}  ({info['count']}건)\n"
            f"  내 것    {__import__('skillguard.feed', fromlist=['x']).local_version() or '(없음)'}\n\n"
            f"지금 받을까요?\n(위험 정보만 받습니다. 프로그램은 받지 않습니다.)")
        r.destroy()
        if go:
            from . import feed as _f
            ok, msg = _f.apply(base)
            r2 = tk.Tk(); r2.withdraw(); r2.attributes("-topmost", True)
            messagebox.showinfo("SkillGuard", msg)
            r2.destroy()
    except Exception:
        pass


def _feed(args) -> int:
    """위험 정보(피드) 확인·반영. 프로그램 코드는 절대 받지 않는다."""
    from . import feed as _f
    from . import store as _s

    conf = _s.load_conf()
    if args.feed_url:
        url = args.feed_url.strip().rstrip("/")
        if not url.lower().startswith("https://"):
            print("https 주소만 쓸 수 있습니다."); return 2
        conf["feed_url"] = url
        _s.save_conf(conf)
        print(f"위험 정보 주소를 저장했습니다: {url}")
        if not (args.check_update or args.update):
            return 0

    base = conf.get("feed_url", "")
    if not base:
        print("위험 정보 주소가 설정되어 있지 않습니다.\n"
              "  skillguard --feed-url https://...   로 먼저 지정하세요.")
        return 2

    try:
        info = _f.check(base)
    except Exception as e:
        print(f"확인하지 못했습니다: {e}")
        return 1

    mine = _f.local_version() or "(없음)"
    print(f"  사이트  {info['feed_version']}  ({info['count']}건, {info['published']})")
    print(f"  내 것    {mine}")

    if info["app_newer"]:
        print(f"\n  새 프로그램 {info['app_version']} 이(가) 올라와 있습니다.")
        print(f"  {info['app_url']}")
        print("  프로그램은 자동으로 받지 않습니다. 위 주소에서 직접 받으세요.")

    if not info["newer"]:
        print("\n최신입니다.")
        return 0

    if args.update:
        ok, msg = _f.apply(base)
        print("\n" + msg)
        return 0 if ok else 1

    if args.notify:
        _nag(info, base)
        return 0

    print("\n새 위험 정보가 있습니다.  skillguard --update  로 받으세요.")
    return 0


def _diagnose() -> int:
    """왜 안 켜지는지 사람이 읽을 수 있게 알려 준다."""
    import platform
    print("[SkillGuard 진단]\n")
    print(f"  운영체제   {platform.system()} {platform.release()}")
    print(f"  파이썬     {sys.version.split()[0]}")
    print(f"  실행 파일  {sys.executable}")
    print(f"  프로그램   {Path(__file__).parent}")
    ok = True
    for mod in ("tkinter", "sqlite3", "http.server", "webbrowser"):
        try:
            __import__(mod)
            print(f"  모듈 {mod:14} 정상")
        except Exception as exc:
            ok = False
            print(f"  모듈 {mod:14} 실패 — {exc!r}")
    try:
        from . import rules, targets, engine, server     # noqa: F401
        print(f"  규칙 {len(rules.RULES)}개 읽음")
        from . import feed, feedmatch
        ver, entries = feed.current()
        used, unused = feedmatch.coverage(entries)
        print(f"  위험 목록 {len(entries)}건 중 {len(used)}건을 검사에 사용 (버전 {ver})")
        for i in unused:
            print(f"    쓰지 못하는 항목: {i}")
    except Exception as exc:
        ok = False
        print(f"  규칙 읽기 실패 — {exc!r}")
    ui = Path(__file__).parent / "ui" / "index.html"
    print(f"  화면 파일  {'있음' if ui.is_file() else '없음 — 압축을 다시 푸세요'}  {ui}")
    try:
        import socket
        s_ = socket.socket(); s_.bind(("127.0.0.1", 0))
        print(f"  포트 열기  정상 (시험 포트 {s_.getsockname()[1]})")
        s_.close()
    except Exception as exc:
        ok = False
        print(f"  포트 열기  실패 — {exc!r}")
    print("\n  " + ("문제를 찾지 못했습니다." if ok else "위의 '실패' 줄이 원인입니다."))
    return 0 if ok else 1


def _app() -> int:
    """브라우저 화면. 창을 띄우지 않고 죽으면 원인을 알 수 없으므로
    오류는 반드시 화면과 기록 파일 양쪽에 남긴다."""
    from . import store
    try:
        conf = store.load_conf()
        from .server import serve
        httpd, url = serve(conf)
    except Exception:
        import traceback
        store.ensure()
        logp = store.HOME / "start-error.log"
        tb = traceback.format_exc()
        try:
            logp.write_text(tb, "utf-8")
        except Exception:
            pass
        print("SkillGuard 를 시작하지 못했습니다.\n")
        print(tb)
        print(f"\n이 내용을 알려 주세요. 기록: {logp}")
        input("\n엔터를 누르면 닫힙니다...")
        return 1

    print("=" * 58)
    print("  SkillGuard 가 켜졌습니다.")
    print("=" * 58)
    print(f"\n  브라우저가 자동으로 열립니다. 안 열리면 아래 주소를")
    print(f"  복사해서 브라우저에 붙여 넣으세요.\n")
    print(f"    {url}\n")
    print("  이 창을 닫으면 SkillGuard 도 꺼집니다.")
    print("=" * 58)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n종료합니다.")
    return 0


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(
        prog="skillguard",
        description="AI 스킬·플러그인·MCP 설정 검사 (정적 검사, 대상 코드를 실행하지 않음)")
    ap.add_argument("paths", nargs="*", help="검사할 파일 또는 폴더")
    ap.add_argument("--installed", action="store_true", help="이 PC에 설치된 것 전체 검사")
    ap.add_argument("--sweep", action="store_true",
                    help="드라이브 전체를 훑어 숨어 있는 스킬·플러그인까지 찾는다 (느림)")
    ap.add_argument("--lang", choices=["auto", "ko", "en"], default=None,
                    help="화면 언어. 기본은 컴퓨터 설정을 따른다")
    ap.add_argument("--only", metavar="분류",
                    help="분류만 골라 검사: skill, agent, plugin, mcp, extension (쉼표로 여러 개)")
    ap.add_argument("--watch", action="store_true", help="실시간 감시 (Ctrl+C로 중지)")
    ap.add_argument("--gui", action="store_true", help="대시보드 실행 (tkinter)")
    ap.add_argument("--app", action="store_true", help="웹 화면 실행 (브라우저)")
    ap.add_argument("--diagnose", action="store_true", help="실행 환경 점검")
    ap.add_argument("--changed", action="store_true",
                    help="지난 검사 이후 바뀐 것과 새로 생긴 것만 검사 (빠름)")
    ap.add_argument("--forget-cache", action="store_true",
                    help="저장해 둔 지난 결과를 버린다")
    ap.add_argument("--tray", action="store_true",
                    help="트레이에 상주하며 실시간 감시 (화면도 같이 열림)")
    ap.add_argument("--approve", action="store_true", help="검사 결과를 기준선으로 승인")
    ap.add_argument("--verify", action="store_true", help="승인 이후 변조 여부만 확인")
    ap.add_argument("--quarantine", action="store_true", help="'사용 금지' 항목을 격리 폴더로 이동")
    ap.add_argument("--json", metavar="FILE", help="결과를 JSON으로 저장")
    ap.add_argument("--html", metavar="FILE", help="결과를 HTML 보고서로 저장")
    ap.add_argument("--quiet", action="store_true", help="요약만 출력")
    ap.add_argument("--share", metavar="FILE", help="제보 파일 만들기 (내용 미리보기 후 저장)")
    ap.add_argument("--share-note", metavar="글", default="", help="제보에 붙일 메모")
    ap.add_argument("--submit", action="store_true", help="설정된 주소로 제보 전송 (HTTPS만)")
    ap.add_argument("--collect", metavar="폴더", help="[집계] 제보 파일들을 중앙 DB에 쌓는다")
    ap.add_argument("--admin", action="store_true",
                    help="[집계] 쌓인 DB로 운영 대시보드를 다시 만들고 연다")
    ap.add_argument("--db", metavar="FILE", default="skillguard-central.db", help="[집계] DB 경로")
    ap.add_argument("--dashboard", metavar="FILE", default="skillguard-dashboard.html",
                    help="[집계] 대시보드 저장 경로")
    ap.add_argument("--feed-url", metavar="주소",
                    help="위험 정보 사이트 주소를 저장한다 (https 만)")
    ap.add_argument("--check-update", action="store_true",
                    help="새 위험 정보가 올라왔는지 확인만 한다 (받지 않음)")
    ap.add_argument("--update", action="store_true",
                    help="새 위험 정보를 받아 반영한다 (프로그램은 받지 않음)")
    ap.add_argument("--notify", action="store_true",
                    help="--check-update 와 같이: 창이 없는 예약 실행에서 알림창으로 알린다")
    ap.add_argument("--version", action="version", version=f"SkillGuard {__version__}")
    args = ap.parse_args(argv)
    if args.lang:
        from .i18n import set_lang
        set_lang(args.lang)

    if args.feed_url or args.check_update or args.update:
        return _feed(args)

    if args.forget_cache:
        from . import cache as _c
        try:
            _c.CACHE.unlink()
            print("지난 결과를 버렸습니다. 다음 검사는 전부 다시 읽습니다.")
        except FileNotFoundError:
            print("버릴 것이 없습니다.")
        return 0

    if args.diagnose:
        return _diagnose()

    if args.tray:
        try:
            from . import store as _s
            from .tray import TrayApp
            return TrayApp(_s.load_conf()).run()
        except Exception:
            _fatal("SkillGuard 를 시작하지 못했습니다.")
            return 1

    if args.app:
        return _app()

    if args.gui:
        from .gui import main as gui_main
        gui_main()
        return 0

    if args.watch:
        return _watch()

    if args.admin:
        # 새 제보를 넣지 않고, 이미 쌓인 것만 다시 그린다.
        from . import collect as C
        db = Path(args.db)
        if not db.exists():
            print(f"아직 쌓인 것이 없습니다: {db}\n"
                  f"  skillguard --collect <제보폴더>  를 먼저 돌리세요.")
            return 2
        out = C.dashboard(db, Path(args.dashboard))
        print(f"운영 대시보드 — {out}")
        try:
            import webbrowser
            webbrowser.open(Path(out).resolve().as_uri())
        except Exception:
            pass
        return 0

    if args.collect:
        from . import collect as C
        folder = Path(args.collect)
        files = sorted(folder.glob("*.json")) if folder.is_dir() else [folder]
        if not files:
            print(f"제보 파일이 없습니다: {folder}")
            return 2
        added, items, skipped = C.ingest(Path(args.db), files)
        print(f"제보 {added}건 · 항목 {items}개를 {args.db} 에 쌓았습니다.")
        for s_ in skipped:
            print(f"  건너뜀 — {s_}")
        out = C.dashboard(Path(args.db), Path(args.dashboard))
        print(f"대시보드 — {out}")
        return 0

    store.ensure()
    conf = store.load_conf()
    allow = conf.get("allow", {})

    items = []
    if args.sweep:
        print("드라이브 전체를 훑습니다. Ctrl+C 로 멈출 수 있습니다.")
        state = {"n": 0}

        def prog(walked, found, where):
            state["n"] = walked
            print(f"\r  폴더 {walked:,}곳 · 발견 {found}개   ", end="", flush=True)
        items = targets.sweep(conf=conf, on_progress=prog,
                              on_zone=lambda name, why, i, n: print(
                                  f"\n  [{i}/{n}] {name} — {why}"),
                              skip_system=not conf.get("sweep_all", False))
        if targets.sweep.last_note:
            print(f"\n  검사 경로 — {targets.sweep.last_note}")
        known = targets.enumerate_targets(conf)
        have = {str(x).lower() for x, _ in items}
        items += [(x, k) for x, k in known if str(x).lower() not in have]
        print(f"\r  폴더 {state['n']:,}곳을 훑어 검사 대상 {len(items)}개를 찾았습니다.\n")
    elif args.installed or args.only or not args.paths:
        items = targets.enumerate_targets(conf)
        if args.only:
            want = {x.strip().lower() for x in args.only.split(",") if x.strip()}
            bad = want - set(targets.GROUP_NAME)
            if bad:
                print(f"알 수 없는 분류: {', '.join(sorted(bad))}")
                print(f"쓸 수 있는 값: {', '.join(targets.GROUP_NAME)}")
                return 2
            items = [(p, k) for p, k in items if targets.group_of(k) in want]
            print(f"분류 {', '.join(targets.GROUP_NAME[w] for w in sorted(want))} 만 검사합니다 "
                  f"— 대상 {len(items)}개\n")
        if not items:
            print("설치된 AI 스킬·플러그인·MCP 설정을 찾지 못했습니다.")
    for p in args.paths:
        items.append((Path(p), "사용자 지정"))

    if args.changed:
        shown = {"n": 0}

        def _tick(res, i, total):
            shown["n"] = i
            if not args.quiet:
                print(f"\r  다시 읽는 중 {i}/{total}   ", end="", flush=True)

        results, stats = targets.scan_many(items, allow, on_one=_tick, incremental=True)
        if not args.quiet:
            print(f"\r  변경된 것만 검사 — {stats['scanned']}개 다시 읽고, "
                  f"{stats['reused']}개는 지난 결과를 그대로 썼습니다.\n")
        if stats.get("skipped") and not args.quiet:
            print(f"  허용해 둔 {stats['skipped']}개는 건너뛰었습니다.\n")
        if stats["reused"] and not args.quiet:
            print("  (지난 결과를 쓴 항목은 보고서에 나오지 않습니다. "
                  "전부 보려면 --changed 없이 돌리세요.)\n")
    else:
        results = [scan_path(path, kind, allow) for path, kind in items]

    if args.verify:
        changes = store.diff(results)
        if not changes:
            print("승인한 상태와 같습니다. 변조 없음.")
            return 0
        print(f"승인 이후 바뀐 항목 {len(changes)}개")
        for path, how in changes:
            print(f"  [{how}] {path}")
        return 3

    for r in results:
        print(to_text(r, verbose=not args.quiet))
        print()

    counts = {"사용 금지": 0, "확인 후 사용": 0, "검토 권장": 0, "이상 없음": 0}
    for r in results:
        counts[r.verdict] = counts.get(r.verdict, 0) + 1
    print("─" * 60)
    print(f"대상 {len(results)}개 · " + " · ".join(f"{verdict_word(k)} {v}" for k, v in counts.items() if v))

    changes = store.diff(results)
    if changes:
        print(f"\n승인 이후 바뀐 항목 {len(changes)}개")
        for path, how in changes[:20]:
            print(f"  [{how}] {path}")

    if args.json:
        Path(args.json).write_text(
            json.dumps(_results_json(results), ensure_ascii=False, indent=2), "utf-8")
        print(f"JSON 저장 — {args.json}")
    if args.html:
        out = to_html(results, Path(args.html))
        print(f"HTML 저장 — {out}")

    if args.quarantine:
        for r in results:
            if r.verdict == "사용 금지" and not store.movable(r.target):
                print(f"옮기지 않음 — {r.target} (설정 파일입니다. 문제가 된 서버 항목만 지우세요)")
            elif r.verdict == "사용 금지":
                try:
                    dest = store.quarantine(r.target)
                    print(f"격리함 — {r.target} → {dest}")
                    store.log(f"CLI 격리 {r.target} → {dest}")
                except Exception as exc:
                    print(f"격리 실패 — {r.target}: {exc}")

    if args.approve:
        n = store.approve(results)
        print(f"{n}건을 기준선으로 승인했습니다.")

    if args.share or args.submit:
        from . import share as S
        payload = S.build(results, args.share_note)
        print()
        print(S.preview(payload))
        problems = S.audit(payload)
        if problems:
            print()
            print("자체 점검에 걸려 중단합니다:")
            for pr in problems:
                print(f"  - {pr}")
            return 4
        if args.share:
            print()
            print(f"제보 파일 저장 — {S.save(payload, Path(args.share))}")
        if args.submit:
            ep = conf.get("share_endpoint") or ""
            if not ep:
                print("\n전송 주소가 설정돼 있지 않습니다. "
                      "config.json 의 share_endpoint 에 HTTPS 주소를 넣으세요.")
                return 4
            try:
                print(f"\n전송 — {S.send(payload, ep)}")
            except Exception as exc:
                print(f"\n전송 실패 — {exc}")
                return 4

    if counts.get("사용 금지"):
        return 3
    if counts.get("확인 후 사용"):
        return 1
    return 0


def _watch() -> int:
    from .watcher import Watcher
    store.ensure()

    def on_event(level, msg):
        mark = "⚠" if level == "alert" else "·"
        print(f"[{time.strftime('%H:%M:%S')}] {mark} {msg}", flush=True)

    def on_alert(res, why):
        print(f"    판정 {verdict_word(res.verdict)} · 위험도 {res.score}", flush=True)
        for f in res.findings[:5]:
            print(f"    - [{f.sev}] {f.msg} ({f.where}:{f.line})", flush=True)

    w = Watcher(on_event=on_event, on_alert=on_alert)
    w.start()
    print("실시간 감시 중입니다. Ctrl+C로 중지합니다.", flush=True)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\n중지합니다.")
    finally:
        w.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
