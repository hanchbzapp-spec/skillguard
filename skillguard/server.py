# -*- coding: utf-8 -*-
"""로컬 웹 화면 — 검사 엔진을 브라우저에서 쓴다.

보안 도구가 포트를 여는 건 그 자체로 위험이다. 그래서 네 겹으로 막는다.

  1. 127.0.0.1 에만 묶는다. 바깥에서는 아예 닿지 않는다.
  2. 포트는 매번 OS가 주는 임의 포트.
  3. 1회용 토큰이 없으면 어떤 요청도 받지 않는다.
  4. Host 머리글을 확인한다 (DNS 리바인딩 차단).

화면은 브라우저가 그리고, 검사는 기존 엔진이 그대로 한다.
"""
import json
import mimetypes
import os
import secrets
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from . import store, submit, targets
from .i18n import t as _, lang, set_lang
from .provenance import collect as collect_origin
from .report import to_html
from .rules import SEV_KO

UI = Path(__file__).parent / "ui"
TOKEN = secrets.token_urlsafe(24)
DRAFT = {}      # 격리 창에 보여준 제보 내용. 보여준 그대로 보내려고 붙들어 둔다


class Job:
    """검사 한 번. 화면이 폴링으로 진행 상황을 가져간다."""

    def __init__(self):
        self.lock = threading.Lock()
        self.phase = "idle"        # idle | sweep | scan | done
        self.zone = ""
        self.walked = 0
        self.found = 0
        self.done = 0
        self.total = 0
        self.where = ""
        self.rows = []
        self.results = []
        self.note = ""
        self.reused = 0
        self.stop = False
        self.started = 0.0

    def snapshot(self, since=0):
        with self.lock:
            return {
                "phase": self.phase, "zone": self.zone, "walked": self.walked,
                "found": self.found, "done": self.done, "total": self.total,
                "where": self.where, "note": self.note, "reused": self.reused,
                "elapsed": round(time.time() - self.started, 1) if self.started else 0,
                "rows": self.rows[since:], "cursor": len(self.rows),
            }


JOB = Job()
WATCH = {"obj": None}     # 실시간 감시기. 화면에서 켜고 끌 수 있게 여기 둔다
CONF = {}


def _row(res, idx):
    try:
        origins = collect_origin(res.target, res.kind)
    except Exception:
        origins = []
    if not origins:
        who = ""
    elif len(origins) == 1:
        who = origins[0].who or ""
    else:
        who = f"{len(origins)}"
    c = res.counts()
    return {
        "i": idx,
        "name": res.target.name or str(res.target),
        "path": str(res.target),
        "kind": _(res.kind),
        "group": targets.group_of(res.kind),
        "verdict": res.verdict, "alarm": res.alarm,
        "origin": _(res.origin_label),
        "tag": res.origin_tag,
        "who": who,
        "crit": c["critical"], "high": c["high"],
        "score": res.score,
        "strong": len(res.strong), "weak": len(res.weak),
    }


def _cached_row(path, kind, hit, idx):
    """지난 결과에서 되살린 행. 사람이 구별할 수 있게 표시한다."""
    return {
        "i": -1 - idx, "name": path.name or str(path), "path": str(path),
        "kind": _(hit.get("kind", kind)), "group": targets.group_of(kind),
        "verdict": hit.get("verdict", "이상 없음"), "alarm": bool(hit.get("alarm")),
        "origin": _(hit.get("origin", "")), "tag": hit.get("tag", "user"),
        "who": "", "crit": hit.get("crit", 0), "high": hit.get("high", 0),
        "score": hit.get("score", 0), "strong": hit.get("strong", 0),
        "weak": hit.get("weak", 0), "cached": hit.get("at", ""),
    }


def _skip_row(path, kind, row, idx):
    """허용해 둬서 이번에 건너뛴 항목."""
    return {
        "i": -1 - idx, "name": path.name or str(path), "path": str(path),
        "kind": _(kind), "group": targets.group_of(kind),
        "verdict": "허용함", "was": row.get("verdict", ""), "allowed": row.get("at", ""),
        "origin": "", "tag": "allowed", "who": "", "crit": 0, "high": 0,
        "score": 0, "strong": 0, "weak": 0,
    }


def run_scan(group=None, deep=False, incremental=False, pick_path="", pick_kind="",
             drives=None):
    """백그라운드에서 검사를 돌린다.

    pick_path 가 있으면 그 폴더(또는 파일)만 본다 — 사람이 직접 고른 것이다.
    폴더는 그 아래를 통째로 훑고, 파일은 그 하나만 본다.
    """
    J = JOB
    with J.lock:
        J.phase = "sweep" if deep else "scan"
        J.zone = ""; J.walked = J.found = J.done = J.total = 0
        J.where = ""; J.rows = []; J.results = []; J.note = ""; J.reused = 0
        J.stop = False; J.started = time.time()

    def on_zone(name, why, i, n):
        with J.lock:
            J.zone = f"{i}/{n} {name}"

    def on_prog(walked, found, where):
        with J.lock:
            J.walked, J.found, J.where = walked, found, where

    try:
        if pick_path:
            pp = Path(pick_path)
            if pick_kind == "file":
                items = [(pp, targets.kind_of_path(pp))]
            else:
                items = targets.sweep(roots=[pp], conf=CONF, on_zone=on_zone,
                                      on_progress=on_prog, should_stop=lambda: J.stop,
                                      skip_system=False)
                if not items:
                    # 아는 모양이 하나도 없으면 고른 폴더 자체라도 본다 —
                    # "찾은 게 없다"로 끝내면 사람은 검사가 안 된 줄 안다
                    items = [(pp, targets.kind_of_path(pp))]
                with J.lock:
                    J.note = targets.sweep.last_note
        elif deep and group is None:
            # 고른 드라이브가 있으면 그것만 훑는다. 비어 있으면 전부.
            roots = None
            if drives:
                roots = [Path(x) for x in drives if Path(x).exists()]
                # 고른 드라이브가 중간에 빠졌을 수 있다. 빈 목록으로 훑으면
                # 아무것도 못 찾고 조용히 끝난다 — 그럴 바엔 전체를 본다.
                if not roots:
                    roots = None
            items = targets.sweep(roots=roots, conf=CONF, on_zone=on_zone,
                                  on_progress=on_prog,
                                  should_stop=lambda: J.stop,
                                  skip_system=not CONF.get("sweep_all", False))
            known = targets.enumerate_targets(CONF)
            have = {str(p).lower() for p, _k in items}
            items += [(p, k) for p, k in known if str(p).lower() not in have]
            with J.lock:
                J.note = targets.sweep.last_note
        else:
            items = targets.enumerate_targets(CONF)
            if group:
                items = [(p, k) for p, k in items if targets.group_of(k) == group]

        with J.lock:
            J.phase = "scan"; J.total = len(items); J.where = ""

        def on_one(res, i, total):
            with J.lock:
                J.done = i
                J.where = str(res.target)
                J.results.append(res)
                J.rows.append(_row(res, len(J.results) - 1))

        def on_reuse(path, kind, hit):
            with J.lock:
                J.reused += 1
                J.rows.append(_cached_row(path, kind, hit, len(J.rows)))
                J.done = J.reused + len([r for r in J.results])

        def on_skip(path, kind, row, i, total):
            with J.lock:
                J.done = i
                J.rows.append(_skip_row(path, kind, row, len(J.rows)))

        _res, stats = targets.scan_many(
            items, CONF.get("allow", {}), should_stop=lambda: J.stop,
            on_one=on_one, incremental=incremental, on_reuse=on_reuse,
            on_skip=on_skip)
        with J.lock:
            if incremental:
                J.note = (f"변경된 것만 검사 — {stats['scanned']}개 다시 읽고 "
                          f"{stats['reused']}개는 지난 결과를 썼습니다.")
    except Exception as exc:
        with J.lock:
            J.note = f"오류: {exc!r}"
    finally:
        with J.lock:
            J.phase = "done"
        try:
            store.diff(J.results)
        except Exception:
            pass


class Handler(BaseHTTPRequestHandler):
    server_version = "SkillGuard"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass                                   # 콘솔을 더럽히지 않는다

    # ── 안전 확인 ────────────────────────────────────────────
    def _ok(self, qs):
        host = (self.headers.get("Host") or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost"):
            return False                        # DNS 리바인딩 차단
        tok = (qs.get("t", [""])[0] or self.headers.get("X-SG-Token", ""))
        return secrets.compare_digest(tok, TOKEN)

    def _send(self, code, body, ctype="application/json; charset=utf-8"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, ensure_ascii=False).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if not self._ok(qs):
            return self._send(403, {"error": "forbidden"})
        p = u.path

        if p == "/":
            html = (UI / "index.html").read_text("utf-8")
            html = html.replace("__TOKEN__", TOKEN).replace("__LANG__", lang())
            return self._send(200, html, "text/html; charset=utf-8")

        if p.startswith("/static/"):
            rel = p[len("/static/"):]
            f = (UI / rel).resolve()
            if not str(f).startswith(str(UI.resolve())) or not f.is_file():
                return self._send(404, {"error": "not found"})
            ctype = mimetypes.guess_type(f.name)[0] or "application/octet-stream"
            return self._send(200, f.read_bytes(), ctype)

        if p == "/api/state":
            counts = {}
            try:
                for path, kind in targets.enumerate_targets(CONF):
                    g = targets.group_of(kind)
                    counts[g] = counts.get(g, 0) + 1
            except Exception:
                pass
            # 화면 아래에 버전과 마지막 갱신일을 띄우기 위한 값들
            fv, fat, fcnt = "", "", 0
            upd = {"newer": False, "latest": "", "url": "", "at": ""}
            try:
                from . import feed as _feed
                st = _feed.state()
                fv = _feed.current()[0]            # 아직 안 받았으면 내장된 목록의 버전
                fat = (st.get("applied_at", "") or "")[:10]
                fcnt = int(st.get("count", 0) or 0)
                upd = {"newer": bool(st.get("app_newer")),
                       "latest": st.get("app_latest", ""),
                       "url": st.get("app_url", ""),
                       "at": st.get("checked_at", "")}
            except Exception:
                upd = {"newer": False, "latest": "", "url": "", "at": ""}
            from . import __version__ as _appver
            return self._send(200, {
                "counts": counts,
                "total": sum(counts.values()),
                "groups": [{"id": g, "name": _(n)} for g, n, _k in targets.GROUPS],
                "roots": CONF.get("project_roots", []),
                "drives": targets.drive_info(),
                "lang": lang(),
                "app_version": _appver,
                "feed_version": fv,
                "feed_at": fat,
                "feed_count": fcnt,
                "update": upd,
                "watch": {"on": bool(WATCH.get("obj") and WATCH["obj"].running),
                          "roots": len(getattr(WATCH.get("obj"), "roots", []) or []),
                          "alerts": getattr(WATCH.get("obj"), "alerts", 0)},
            })

        if p == "/api/progress":
            since = int(qs.get("since", ["0"])[0] or 0)
            return self._send(200, JOB.snapshot(since))

        if p == "/api/vault":
            return self._send(200, {
                "quarantine": store.list_quarantine(),
                "allowed": sorted(({"path": r.get("path", k), "name": r.get("name", ""), "at": r.get("at", ""),
                                    "was": r.get("verdict", ""), "exists": Path(r.get("path", k)).exists()}
                                   for k, r in store.load_allowed().items() if isinstance(r, dict)),
                                  key=lambda x: x["at"], reverse=True)})

        if p == "/api/detail":
            i = int(qs.get("i", ["-1"])[0])
            with JOB.lock:
                if not (0 <= i < len(JOB.results)):
                    return self._send(404, {"error": "no such item"})
                res = JOB.results[i]
            return self._send(200, _detail(res))

        if p == "/api/draft":
            # 제보하면 나갈 내용. 아직 아무 데도 보내지 않는다.
            i = int(qs.get("i", ["-1"])[0])
            with JOB.lock:
                if not (0 <= i < len(JOB.results)):
                    return self._send(404, {"error": "no such item"})
                res = JOB.results[i]
            DRAFT.clear()
            if not submit.endpoint(CONF):
                return self._send(200, {"can": False})
            try:
                DRAFT.update(res=res, body=submit.build(res, CONF))
            except Exception as exc:
                store.log(f"제보 내용을 만들지 못함 {exc.__class__.__name__}")
                return self._send(200, {"can": False})
            return self._send(200, {"can": True, "body": DRAFT["body"]})

        return self._send(404, {"error": "not found"})

    def do_POST(self):
        u = urlparse(self.path)
        qs = parse_qs(u.query)
        if not self._ok(qs):
            return self._send(403, {"error": "forbidden"})
        n = int(self.headers.get("Content-Length") or 0)
        try:
            body = json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            body = {}
        p = u.path

        if p == "/api/scan":
            if JOB.phase in ("sweep", "scan"):
                return self._send(409, {"error": "already running"})
            g = body.get("group") or None
            pth = (body.get("path") or "").strip()
            pknd = body.get("pick") or ""
            if pth and not Path(pth).exists():
                return self._send(400, {"error": "no such path"})
            drv = body.get("drives")
            drv = [str(x) for x in drv] if isinstance(drv, list) else None
            threading.Thread(
                target=run_scan,
                args=(g, bool(body.get("deep")), bool(body.get("incremental")), pth, pknd,
                      drv),
                daemon=True).start()
            return self._send(200, {"started": True})

        if p == "/api/watch":
            # 실시간 감시 켜기/끄기. 트레이의 같은 기능과 별개로 화면에서도 쓴다.
            want = body.get("on")
            w = WATCH.get("obj")
            try:
                if want and (w is None or not w.running):
                    from .watcher import Watcher
                    if w is None:
                        w = Watcher(); WATCH["obj"] = w
                    w.start()
                elif not want and w is not None and w.running:
                    w.stop()
            except Exception as exc:
                return self._send(200, {"ok": False, "error": str(exc),
                                        "on": bool(w and w.running)})
            w = WATCH.get("obj")
            return self._send(200, {"ok": True,
                                    "on": bool(w and w.running),
                                    "roots": len(getattr(w, "roots", []) or []),
                                    "scans": getattr(w, "scans", 0),
                                    "alerts": getattr(w, "alerts", 0)})

        if p == "/api/checkupdate":
            # 하루 한 번을 기다리지 않고 지금 확인한다.
            # 위험 정보(데이터)만 받고 프로그램은 알리기만 한다 —
            # 코드를 자동으로 받아 실행하는 것이 이 도구가 잡는 공격 경로다.
            base = (CONF.get("feed_url") or "").strip()
            if not base:
                return self._send(400, {"error": "주소가 설정되어 있지 않습니다."})
            try:
                from . import feed as _f
                info = _f.check(base)
                msg = ""
                if info.get("newer"):
                    done, msg = _f.apply(base)
                _f._save_state(dict(_f.state(),
                                    app_newer=bool(info.get("app_newer")),
                                    app_latest=info.get("app_version", ""),
                                    app_url=info.get("app_url", ""),
                                    checked_at=time.strftime("%Y-%m-%d %H:%M")))
                return self._send(200, {
                    "ok": True,
                    "feed_newer": bool(info.get("newer")),
                    "feed_version": info.get("feed_version", ""),
                    "count": info.get("count", 0),
                    "app_newer": bool(info.get("app_newer")),
                    "app_latest": info.get("app_version", ""),
                    "app_url": info.get("app_url", ""),
                    "msg": msg,
                })
            except Exception as exc:
                return self._send(200, {"ok": False, "error": str(exc)})

        if p == "/api/settings":
            # 검사 폴더와 언어를 저장한다. 둘 다 사람이 직접 정하는 값이다.
            roots = body.get("roots")
            if isinstance(roots, list):
                clean, seen = [], set()
                for r in roots[:40]:
                    r = str(r or "").strip()
                    if not r or r.lower() in seen:
                        continue
                    try:
                        if not Path(r).is_dir():
                            continue
                    except OSError:
                        continue
                    seen.add(r.lower()); clean.append(r)
                CONF["project_roots"] = clean
            lg = body.get("lang")
            if lg in ("ko", "en"):
                CONF["lang"] = lg
                set_lang(lg)
            store.save_conf(CONF)
            return self._send(200, {"ok": True,
                                    "roots": CONF.get("project_roots", []),
                                    "lang": lang()})

        if p == "/api/pick":
            # 운영체제 대화상자를 띄워 경로를 받는다. 웹 화면만으로는 실제 경로를 알 수 없다.
            from . import pick as _pick
            got = _pick.ask(body.get("kind") or "dir")
            return self._send(200, {"path": got})

        if p == "/api/stop":
            JOB.stop = True
            return self._send(200, {"stopping": True})

        if p == "/api/report":
            with JOB.lock:
                results = list(JOB.results)
            if not results:
                return self._send(400, {"error": "no results"})
            out = store.HOME / "reports" / f"report-{time.strftime('%Y%m%d-%H%M%S')}.html"
            to_html(results, out)
            try:
                webbrowser.open(out.as_uri())
            except Exception:
                pass
            return self._send(200, {"path": str(out)})

        if p == "/api/quarantine":
            i = int(body.get("i", -1))
            with JOB.lock:
                if not (0 <= i < len(JOB.results)):
                    return self._send(404, {"error": "no such item"})
                res = JOB.results[i]
            try:
                dest = store.quarantine(res.target)
                store.log(f"수동 격리 {res.target} → {dest}")
                out = {"moved": str(dest)}
                # 사람이 이 창에서 고른 것만, 화면에 보여준 그대로 보낸다
                if body.get("report") is True and DRAFT.get("res") is res:
                    send = dict(DRAFT["body"])
                    if body.get("files") is not True:
                        send["files"] = []
                    out["reported"] = submit.send(send, CONF)
                    store.log(f"제보 {'보냄' if out['reported'] else '못 보냄'} — {res.target.name}")
                DRAFT.clear()
                return self._send(200, out)
            except ValueError as exc:
                return self._send(200, {"error": _(str(exc))})
            except Exception as exc:
                return self._send(500, {"error": repr(exc)})

        if p == "/api/restore":
            try:
                dest = store.restore(str(body.get("id") or ""))
                store.log(f"격리 되돌림 {dest}")
                return self._send(200, {"restored": str(dest)})
            except ValueError as exc:
                return self._send(200, {"error": _(str(exc))})
            except Exception as exc:
                return self._send(500, {"error": repr(exc)})

        if p == "/api/allow":
            i = int(body.get("i", -1))
            with JOB.lock:
                if not (0 <= i < len(JOB.results)):
                    return self._send(404, {"error": "no such item"})
                res = JOB.results[i]
            try:
                row = store.allow_item(res)
                return self._send(200, {"allowed": row["at"]})
            except ValueError as exc:
                return self._send(200, {"error": _(str(exc))})
            except Exception as exc:
                return self._send(500, {"error": repr(exc)})

        if p == "/api/disallow":
            return self._send(200, {"ok": store.disallow(str(body.get("path") or ""))})

        return self._send(404, {"error": "not found"})


def _detail(res):
    from .explain import build as build_story
    out = {"name": res.target.name, "path": str(res.target),
           "verdict": res.verdict, "alarm": res.alarm, "score": res.score,
           "movable": store.movable(res.target),
           "confirmed": any(f.rule_id == "IOC-01" for f in res.findings),
           "origins": [], "entries": [], "chain": [], "findings": [],
           "notes": [_(n) for n in res.notes],
           "gaps": [f"{_(w)} ({c})" for w, c in (res.gaps or {}).items()]}
    try:
        for o in collect_origin(res.target, res.kind):
            out["origins"].append({
                "label": o.label, "who": o.who, "version": o.version,
                "source": o.source, "trust": _(o.trust_ko),
                "link": o.repo or o.homepage,
                "notes": [_(x) for x in o.notes]})
    except Exception:
        pass
    if res.findings:
        try:
            st = build_story(res)
            out["entries"] = [{"when": e.when, "what": e.what, "where": e.where}
                              for e in st.entries]
            out["chain"] = [_(c).replace("**", "") for c in st.chain]
        except Exception:
            pass
    for f in sorted(res.findings, key=lambda f: (f.confidence != "high", f.sev)):
        out["findings"].append({
            "id": f.rule_id, "sev": f.sev, "sevName": _(SEV_KO[f.sev]),
            "cat": _(f.cat), "msg": _(f.msg), "advice": _(f.advice),
            "where": f.where, "line": f.line, "ref": f.ref,
            "weak": f.confidence != "high", "why": _(f.why_low or ""),
            "context": f.context or f.excerpt or ""})
    return out


def serve(conf=None, open_browser=True):
    """서버를 띄우고 주소를 돌려준다."""
    global CONF
    CONF = conf or store.load_conf()
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = httpd.server_address[1]
    url = f"http://127.0.0.1:{port}/?t={TOKEN}"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    if open_browser:
        try:
            from .applaunch import open_app
            serve.how = open_app(url)
        except Exception:
            try:
                webbrowser.open(url)
                serve.how = "browser"
            except Exception:
                serve.how = ""
    return httpd, url
