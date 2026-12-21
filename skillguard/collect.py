# -*- coding: utf-8 -*-
"""중앙 집계 — 각 PC에서 올라온 제보를 모아 한눈에 본다.

서버가 없어도 된다. 제보 JSON 을 공유 폴더에 모으기만 하면
이 도구가 DB 로 쌓고 대시보드를 만든다.
"""
import html
import json
import sqlite3
import time
from pathlib import Path
from typing import List, Tuple

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS report(
  id INTEGER PRIMARY KEY, device TEXT, os TEXT, at TEXT,
  scanned INTEGER, note TEXT, src TEXT,
  app TEXT DEFAULT '', feed TEXT DEFAULT '', UNIQUE(device, at));
CREATE TABLE IF NOT EXISTS item(
  id INTEGER PRIMARY KEY, report_id INTEGER, device TEXT, at TEXT,
  name TEXT, item_id TEXT, kind TEXT, origin TEXT, vendor TEXT,
  verdict TEXT, score INTEGER, fingerprint TEXT,
  publisher TEXT, version TEXT, source TEXT, rules TEXT, ioc INTEGER);
CREATE INDEX IF NOT EXISTS ix_item_name ON item(name, version);
CREATE INDEX IF NOT EXISTS ix_item_dev ON item(device);
"""


def _migrate(con):
    """예전에 만들어진 DB 에 빠진 열을 더한다. 있으면 조용히 넘어간다."""
    for col in ("app", "feed"):
        try:
            con.execute(f"ALTER TABLE report ADD COLUMN {col} TEXT DEFAULT ''")
        except Exception:
            pass


def ingest(db_path: Path, files: List[Path]) -> Tuple[int, int, List[str]]:
    """제보 파일들을 DB 에 쌓는다. 같은 제보는 다시 넣지 않는다."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(db_path)
    con.executescript(SCHEMA_SQL)
    _migrate(con)
    added = items = 0
    skipped = []
    for f in files:
        try:
            d = json.loads(f.read_text("utf-8"))
        except Exception as exc:
            skipped.append(f"{f.name}: 읽지 못함 ({exc.__class__.__name__})")
            continue
        if not isinstance(d, dict) or not str(d.get("schema", "")).startswith("skillguard-report/"):
            skipped.append(f"{f.name}: SkillGuard 제보 형식이 아님")
            continue
        try:
            cur = con.execute(
                "INSERT OR IGNORE INTO report(device,os,at,scanned,note,src,app,feed)"
                " VALUES(?,?,?,?,?,?,?,?)",
                (d.get("device", ""), d.get("os", ""), d.get("at", ""),
                 int(d.get("scanned") or 0), d.get("note", ""), f.name,
                 str(d.get("app") or ""), str(d.get("feed") or "")))
            if cur.rowcount == 0:
                continue
            rid = cur.lastrowid
            added += 1
            for it in d.get("items") or []:
                con.execute(
                    "INSERT INTO item(report_id,device,at,name,item_id,kind,origin,vendor,"
                    "verdict,score,fingerprint,publisher,version,source,rules,ioc)"
                    " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                    (rid, d.get("device", ""), d.get("at", ""),
                     it.get("name", ""), it.get("id", ""), it.get("kind", ""),
                     it.get("origin", ""), it.get("vendor", ""), it.get("verdict", ""),
                     int(it.get("score") or 0), it.get("fingerprint", ""),
                     it.get("publisher", ""), it.get("version", ""), it.get("source", ""),
                     ",".join(it.get("rules") or []), 1 if it.get("ioc") else 0))
                items += 1
        except sqlite3.Error as exc:
            skipped.append(f"{f.name}: 저장 실패 ({exc})")
    con.commit()
    con.close()
    return added, items, skipped


def dashboard(db_path: Path, out: Path) -> Path:
    con = sqlite3.connect(db_path)
    con.row_factory = sqlite3.Row
    q = lambda s, *a: con.execute(s, a).fetchall()

    devices = q("SELECT COUNT(DISTINCT device) n FROM report")[0]["n"]
    reports = q("SELECT COUNT(*) n FROM report")[0]["n"]
    bad = q("SELECT COUNT(*) n FROM item WHERE verdict='사용 금지'")[0]["n"]
    iocs = q("SELECT COUNT(*) n FROM item WHERE ioc=1")[0]["n"]
    last = q("SELECT MAX(at) a FROM report")[0]["a"] or "-"

    spread = q("""SELECT name, version, publisher, kind, verdict, ioc,
                         COUNT(DISTINCT device) dev, COUNT(*) hits
                  FROM item WHERE verdict IN ('사용 금지','확인 후 사용')
                  GROUP BY name, version ORDER BY ioc DESC, dev DESC, hits DESC LIMIT 60""")
    rules = q("""SELECT rules FROM item WHERE rules<>''""")
    tally = {}
    for r in rules:
        for x in r["rules"].split(","):
            if x:
                tally[x] = tally.get(x, 0) + 1
    top_rules = sorted(tally.items(), key=lambda kv: -kv[1])[:20]
    # 운영에서 실제로 보는 두 가지 — 누가 구버전인가, 누가 안 들어오고 있나
    vers = q("""SELECT COALESCE(NULLIF(app,''),'모름') v, COUNT(DISTINCT device) dev,
                       MAX(at) last
                FROM report GROUP BY v ORDER BY dev DESC""")
    feeds = q("""SELECT COALESCE(NULLIF(feed,''),'아직 안 받음') f, COUNT(DISTINCT device) dev
                 FROM report GROUP BY f ORDER BY dev DESC""")
    import datetime as _dt
    _today = _dt.date.today()
    def _days(a):
        try:
            return (_today - _dt.date.fromisoformat(str(a)[:10])).days
        except Exception:
            return None
    seen = q("""SELECT device, MAX(at) at FROM report GROUP BY device""")
    act7 = sum(1 for r in seen if (_days(r["at"]) or 999) <= 7)
    act30 = sum(1 for r in seen if (_days(r["at"]) or 999) <= 30)
    stale = sorted([(r["device"], r["at"], _days(r["at"])) for r in seen
                    if (_days(r["at"]) or 0) > 14], key=lambda t: -(t[2] or 0))[:30]

    bydev = q("""SELECT device, MAX(at) at,
                        SUM(verdict='사용 금지') bad, SUM(verdict='확인 후 사용') warn,
                        SUM(ioc) ioc
                 FROM item GROUP BY device ORDER BY ioc DESC, bad DESC LIMIT 60""")
    con.close()

    def rows(rs, cols):
        return "".join("<tr>" + "".join(f"<td>{html.escape(str(r[c] if r[c] is not None else ''))}</td>"
                                        for c in cols) + "</tr>" for r in rs)

    ver_rows = "".join(
        f"<tr><td>{html.escape(str(r['v']))}</td><td>{r['dev']}</td>"
        f"<td>{html.escape(str(r['last'] or '-'))}</td></tr>" for r in vers)
    feed_rows = "".join(
        f"<tr><td>{html.escape(str(r['f']))}</td><td>{r['dev']}</td></tr>" for r in feeds)
    stale_rows = "".join(
        f"<tr><td>{html.escape(str(d))}</td><td>{html.escape(str(a))}</td>"
        f"<td>{n}일</td></tr>" for d, a, n in stale)

    spread_rows = "".join(
        f"<tr class='{'ioc' if r['ioc'] else ''}'>"
        f"<td>{html.escape(r['name'])}</td><td>{html.escape(r['version'] or '-')}</td>"
        f"<td>{html.escape(r['publisher'] or '불명')}</td><td>{html.escape(r['kind'])}</td>"
        f"<td class='v'>{html.escape(r['verdict'])}</td>"
        f"<td class='num'>{r['dev']}</td><td class='num'>{r['hits']}</td>"
        f"<td>{'확정 악성' if r['ioc'] else ''}</td></tr>" for r in spread)

    doc = f"""<!DOCTYPE html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>SkillGuard 집계</title><style>
body{{font-family:'Malgun Gothic','Segoe UI',system-ui,sans-serif;margin:0;background:#f4f5f7;color:#172b4d;font-size:14px}}
header{{background:#172b4d;color:#fff;padding:18px 26px}} header h1{{margin:0;font-size:18px}}
header p{{margin:5px 0 0;opacity:.75;font-size:12.5px}}
main{{max-width:1180px;margin:0 auto;padding:18px}}
section{{background:#fff;border-radius:6px;padding:16px 20px;margin-bottom:12px;box-shadow:0 1px 2px rgba(9,30,66,.14)}}
h2{{font-size:13px;margin:0 0 10px;color:#5e6c84}}
.grid{{display:flex;gap:10px;flex-wrap:wrap}}
.card{{flex:1;min-width:150px;border:1px solid #ebecf0;border-radius:5px;padding:12px 14px}}
.card .t{{font-size:11.5px;color:#6b778c;font-weight:700}}
.card .n{{font-size:26px;font-weight:700;line-height:1.2}}
.card.hot .n{{color:#bf2600}}
table{{width:100%;border-collapse:collapse;font-size:12.5px}}
th{{text-align:left;color:#6b778c;font-weight:700;border-bottom:1px solid #dfe1e6;padding:6px 7px;font-size:11.5px}}
td{{border-bottom:1px solid #f0f1f3;padding:6px 7px}}
td.num{{text-align:center;font-weight:700}} td.v{{font-weight:700}}
tr.ioc{{background:#ffebe6}} tr.ioc td{{color:#bf2600}}
code{{font-family:Consolas,monospace;background:#f4f5f7;padding:1px 5px;border-radius:3px}}
.note{{margin:12px 0 0;padding:10px 14px;background:#e9f2ff;border-left:3px solid #4c9aff;
  border-radius:0 4px 4px 0;font-size:12.5px;color:#44546f;line-height:1.6}}
footer{{max-width:1180px;margin:0 auto;padding:0 18px 30px;color:#6b778c;font-size:11.5px;line-height:1.7}}
</style></head><body>
<header><h1>SkillGuard 집계 대시보드</h1>
<p>{time.strftime('%Y-%m-%d %H:%M:%S')} 기준 · 마지막 제보 {html.escape(str(last))}</p></header>
<main>
<section><h2>현황</h2><div class='grid'>
  <div class='card'><div class='t'>제보한 PC</div><div class='n'>{devices}</div></div>
  <div class='card'><div class='t'>제보 건수</div><div class='n'>{reports}</div></div>
  <div class='card {'hot' if bad else ''}'><div class='t'>사용 금지 항목</div><div class='n'>{bad}</div></div>
  <div class='card {'hot' if iocs else ''}'><div class='t'>확정 악성 일치</div><div class='n'>{iocs}</div></div>
  <div class='card'><div class='t'>최근 7일 활성</div><div class='n'>{act7}</div></div>
  <div class='card {'hot' if stale else ''}'><div class='t'>2주 넘게 소식 없음</div><div class='n'>{len(stale)}</div></div>
</div>
<div class='note'>여기 쌓인 것은 <b>무엇이 걸렸는가</b> 뿐입니다. 파일 경로·코드 원문·사용자명은 제보에 담기지 않습니다.
같은 항목인지는 이름과 버전으로만 맞춥니다.</div></section>

<section><h2>버전 분포 — 누가 구버전인가</h2>
<table><tr><th>프로그램 버전</th><th>PC 수</th><th>마지막 제보</th></tr>
{ver_rows or "<tr><td colspan=3>아직 없습니다</td></tr>"}</table>
<table style='margin-top:14px'><tr><th>위험 정보 버전</th><th>PC 수</th></tr>
{feed_rows or "<tr><td colspan=2>아직 없습니다</td></tr>"}</table>
<div class='note'>위험 정보 버전이 뒤처진 PC는 최신 위험군을 모르는 상태입니다.
프로그램이 트레이에 떠 있으면 하루 한 번 스스로 받습니다 — 뒤처져 있다면 프로그램이 꺼져 있을 가능성이 큽니다.</div></section>

<section><h2>2주 넘게 소식 없는 PC</h2>
<table><tr><th>기기</th><th>마지막 제보</th><th>며칠째</th></tr>
{stale_rows or "<tr><td colspan=3>없습니다 — 전부 최근에 들어왔습니다</td></tr>"}</table>
<div class='note'>프로그램을 지웠거나, 꺼 두었거나, 그 PC를 안 쓰는 경우입니다. 기기 구분값은 되돌릴 수 없는 해시라 누구인지는 여기서 알 수 없습니다.</div></section>

<section><h2>퍼져 있는 항목 — 몇 대의 PC에서 나왔나</h2>
<table><tr><th>이름</th><th>버전</th><th>제작자</th><th>종류</th><th>판정</th><th>PC 수</th><th>건수</th><th></th></tr>
{spread_rows or "<tr><td colspan=8>아직 없습니다</td></tr>"}</table></section>

<section><h2>많이 걸린 규칙</h2>
<table><tr><th>규칙</th><th>건수</th></tr>
{"".join(f"<tr><td><code>{html.escape(k)}</code></td><td class='num'>{v}</td></tr>" for k, v in top_rules)
 or "<tr><td colspan=2>아직 없습니다</td></tr>"}</table></section>

<section><h2>PC별 요약</h2>
<table><tr><th>기기 식별자</th><th>마지막 제보</th><th>사용 금지</th><th>확인 후 사용</th><th>확정 악성</th></tr>
{rows(bydev, ['device','at','bad','warn','ioc']) or "<tr><td colspan=5>아직 없습니다</td></tr>"}</table>
<div class='note'>기기 식별자는 각 PC 가 한 번 만든 무작위 값입니다. 사용자명·PC 이름이 아니므로
누구의 PC 인지 이 표만으로는 알 수 없습니다. 특정이 필요하면 별도 대장을 따로 관리하세요.</div></section>
</main>
<footer>이 집계는 제보 파일에 담긴 범위만 보여 줍니다. 제보는 각 사용자가 내용을 확인하고 보낸 것입니다.<br>
근로자 모니터링으로 운용하려면 수집 항목·목적·보관기간을 사전에 고지하고 동의를 받아야 합니다.</footer>
</body></html>"""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(doc, "utf-8")
    return out
