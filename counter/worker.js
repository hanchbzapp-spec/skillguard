/* SkillGuard 집계 서버 (Cloudflare Workers + D1).
 *
 * 하는 일 세 가지.
 *   1. 위험 정보(index.json / feed.json)를 내보내면서, 받아간 횟수를 센다
 *      — 클라이언트가 어차피 하루 한 번 받아가므로 별도 통신이 필요 없다.
 *   2. 홈페이지의 내려받기 클릭을 센다.
 *   3. 운영자용 대시보드를 보여준다.
 *
 * 담지 않는 것: IP 주소, 도시·좌표, 사용자 이름, 파일 경로, 검사 내용.
 * 설치 식별자는 월 단위 소금으로 해시해서 넣는다 — 원본은 저장하지 않고,
 * 달이 바뀌면 같은 PC도 다른 값이 되어 장기 추적이 되지 않는다.
 */

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

/* status 는 Response 의 init 으로 들어가야 한다.
   headers 안에 넣으면 'status' 라는 이름의 헤더가 되고 응답은 200 이 된다. */
const json = (o, status = 200) =>
  new Response(JSON.stringify(o), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...CORS },
  });

const today = () => new Date().toISOString().slice(0, 10);
const month = () => new Date().toISOString().slice(0, 7);

const clean = (s, max = 40) =>
  String(s || "").replace(/[^\w.\-]/g, "").slice(0, max);

async function hash(s) {
  const b = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(s));
  return [...new Uint8Array(b)].slice(0, 12)
    .map(x => x.toString(16).padStart(2, "0")).join("");
}

/* 같은 키의 숫자를 올린다. 없으면 만든다. */
async function bump(db, sql, keys) {
  await db.prepare(sql).bind(...keys).run();
}

async function countPing(env, req, ver, feed) {
  const cc = (req.headers.get("cf-ipcountry") || "").slice(0, 2).toUpperCase();
  const day = today();
  await bump(env.DB,
    `INSERT INTO ping(day,ver,feed,cc,n) VALUES(?,?,?,?,1)
     ON CONFLICT(day,ver,feed,cc) DO UPDATE SET n = n + 1`,
    [day, clean(ver), clean(feed), clean(cc, 2)]);

  // 돌고 있는 PC 수. 식별자를 보내지 않으면 이 줄은 건너뛴다.
  const id = clean(new URL(req.url).searchParams.get("d"), 64);
  if (id) {
    const h = await hash(id + "|" + month() + "|" + (env.SALT || ""));
    await bump(env.DB, `INSERT OR IGNORE INTO seen(day,h) VALUES(?,?)`, [day, h]);
  }
}

/* 홈페이지 방문. 사람을 따라다니지 않는다 —
 * 유입은 도메인만, 식별자는 월마다 바뀌는 소금으로 해시해서 넣는다. */
async function countVisit(env, req, body) {
  const cc = (req.headers.get("cf-ipcountry") || "").slice(0, 2).toUpperCase();
  const day = today();
  const ref = String(body.ref || "")
    .replace(/[^A-Za-z0-9.\-]/g, "").slice(0, 60).toLowerCase();
  await bump(env.DB,
    `INSERT INTO visit(day,ref,cc,n) VALUES(?,?,?,1)
     ON CONFLICT(day,ref,cc) DO UPDATE SET n = n + 1`,
    [day, ref, clean(cc, 2)]);

  // 그날의 방문자 수. 접속 주소와 브라우저 종류를 '그날' 의 소금과 함께 해시해서
  // 그 값만 넣는다. 원본은 어디에도 쓰지 않고, 날이 바뀌면 같은 사람도 다른 값이 되어
  // 날짜를 넘겨 따라다닐 수 없다. 브라우저에 아무것도 저장하지 않는다.
  const ip = req.headers.get("cf-connecting-ip") || "";
  if (ip) {
    const ua = (req.headers.get("user-agent") || "").slice(0, 200);
    const h = await hash("v|" + ip + "|" + ua + "|" + day + "|" + (env.SALT || ""));
    await bump(env.DB, `INSERT OR IGNORE INTO vseen(day,h) VALUES(?,?)`, [day, h]);
  }
}

/* 위험 정보는 공개 저장소에서 가져와 그대로 내보낸다.
 * 여기에 사본을 두지 않는다 — 진짜는 git 에 있고, 여기는 통로일 뿐이다. */
async function serveData(env, req, name) {
  const base = (env.DATA_BASE || "").replace(/\/+$/, "");
  if (!base) return json({ error: "DATA_BASE not configured" }, 500);
  const r = await fetch(`${base}/data/${name}`, { cf: { cacheTtl: 300 } });
  if (!r.ok) return json({ error: "upstream " + r.status }, 502);
  const body = await r.text();
  return new Response(body, {
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "public, max-age=300",
      ...CORS,
    },
  });
}

async function adminPage(env, url) {
  const key = url.searchParams.get("key") || "";
  if (!env.ADMIN_KEY || key !== env.ADMIN_KEY) {
    return new Response("Not found", { status: 404 });
  }

  // 기간. from/to 를 주면 그 구간을, 없으면 최근 days 일을 본다.
  const isDay = s => /^\d{4}-\d{2}-\d{2}$/.test(s || "");
  const qFrom = url.searchParams.get("from"), qTo = url.searchParams.get("to");
  let since, until, days;
  if (isDay(qFrom) && isDay(qTo) && qFrom <= qTo) {
    since = qFrom; until = qTo;
    days = Math.min(Math.round((Date.parse(until) - Date.parse(since)) / 86400000) + 1, 400);
  } else {
    days = Math.min(parseInt(url.searchParams.get("days") || "30", 10) || 30, 400);
    until = today();
    since = new Date(Date.now() - (days - 1) * 86400000).toISOString().slice(0, 10);
  }

  const q = async (sql, ...a) => (await env.DB.prepare(sql).bind(...a).all()).results || [];
  const R = [since, until];

  const [dlTot, pingTot, vwTot, dau, mau,
         seenByDay, dlByDay, pingByDay, vwByDay, vuByDay,
         byVer, byFeed, byCc, byRef, vuTot] = await Promise.all([
    q(`SELECT COALESCE(SUM(n),0) n FROM dl   WHERE day BETWEEN ? AND ?`, ...R),
    q(`SELECT COALESCE(SUM(n),0) n FROM ping WHERE day BETWEEN ? AND ?`, ...R),
    q(`SELECT COALESCE(SUM(n),0) n FROM visit WHERE day BETWEEN ? AND ?`, ...R),
    q(`SELECT COUNT(*) n FROM seen WHERE day=?`, today()),
    q(`SELECT COUNT(DISTINCT h) n FROM seen WHERE day>=?`,
      new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10)),
    q(`SELECT day, COUNT(DISTINCT h) n FROM seen  WHERE day BETWEEN ? AND ? GROUP BY day ORDER BY day`, ...R),
    q(`SELECT day, SUM(n) n          FROM dl    WHERE day BETWEEN ? AND ? GROUP BY day ORDER BY day`, ...R),
    q(`SELECT day, SUM(n) n          FROM ping  WHERE day BETWEEN ? AND ? GROUP BY day ORDER BY day`, ...R),
    q(`SELECT day, SUM(n) n          FROM visit WHERE day BETWEEN ? AND ? GROUP BY day ORDER BY day`, ...R),
    q(`SELECT day, COUNT(DISTINCT h) n FROM vseen WHERE day BETWEEN ? AND ? GROUP BY day ORDER BY day`, ...R),
    q(`SELECT ver, SUM(n) n  FROM ping  WHERE day BETWEEN ? AND ? GROUP BY ver ORDER BY n DESC`, ...R),
    q(`SELECT feed, SUM(n) n FROM ping  WHERE day BETWEEN ? AND ? GROUP BY feed ORDER BY n DESC LIMIT 12`, ...R),
    q(`SELECT cc, SUM(n) n   FROM ping  WHERE day BETWEEN ? AND ? AND cc<>'' GROUP BY cc ORDER BY n DESC LIMIT 25`, ...R),
    q(`SELECT ref, SUM(n) n  FROM visit WHERE day BETWEEN ? AND ? GROUP BY ref ORDER BY n DESC LIMIT 25`, ...R),
    q(`SELECT COUNT(DISTINCT h) n FROM vseen WHERE day BETWEEN ? AND ?`, ...R),
  ]);

  // 날짜별 한 줄. 기록이 없는 날도 0 으로 채운다 — 빠진 날이 보여야 한다.
  const mapOf = rs => { const m = {}; for (const r of rs) m[r.day] = r.n; return m; };
  const mVw = mapOf(vwByDay), mVu = mapOf(vuByDay), mDl = mapOf(dlByDay),
        mPing = mapOf(pingByDay), mSeen = mapOf(seenByDay);
  const daily = [];
  for (let d = Date.parse(until); d >= Date.parse(since); d -= 86400000) {
    const k = new Date(d).toISOString().slice(0, 10);
    daily.push({ day: k, vw: mVw[k] || 0, vu: mVu[k] || 0,
                 dl: mDl[k] || 0, ping: mPing[k] || 0, seen: mSeen[k] || 0 });
    if (daily.length >= 400) break;
  }

  const esc = s => String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  const rows = (rs, cols) => rs.length
    ? rs.map(r => "<tr>" + cols.map((c, i) =>
        `<td${i ? ' class="num"' : ""}>${esc(r[c] === "" ? "(직접 방문)" : r[c])}</td>`).join("") + "</tr>").join("")
    : `<tr><td colspan="${cols.length}">아직 기록이 없습니다</td></tr>`;

  const spark = (rs, key) => {
    if (!rs.length) return "";
    const max = Math.max(...rs.map(r => r[key])) || 1;
    return rs.map(r =>
      `<i title="${esc(r.day)}: ${r[key]}" style="height:${Math.round(r[key] / max * 54) + 2}px"></i>`
    ).join("");
  };
  const axis = rs => rs.length
    ? `<div class="axis"><span>${esc(rs[0].day)}</span><span>${esc(rs[rs.length - 1].day)}</span></div>` : "";

  // 기간 바로가기. 지금 주소의 나머지 값(키 포함)은 그대로 둔다.
  const quick = n => {
    const u = new URL(url);
    u.searchParams.set("days", String(n));
    u.searchParams.delete("from"); u.searchParams.delete("to");
    const on = !isDay(qFrom) && n === days;
    return `<a href="${esc(u.pathname + u.search)}"${on ? ' class="on"' : ""}>${n}일</a>`;
  };

  const csvUrl = (() => {
    const u = new URL(url);
    u.pathname = "/admin.csv"; u.searchParams.set("from", since); u.searchParams.set("to", until);
    u.searchParams.delete("days");
    return esc(u.pathname + u.search);
  })();

  return new Response(`<!doctype html><html lang="ko"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<meta name="referrer" content="no-referrer">
<title>SkillGuard — admin</title><style>
*{box-sizing:border-box}body{margin:0;background:#F7F9FC;color:#1A2433;
 font:14px/1.6 Inter,-apple-system,"Segoe UI","Malgun Gothic",sans-serif}
header{background:#0E1F3C;color:#fff;padding:18px 26px}
header h1{margin:0;font-size:17px}header p{margin:4px 0 0;color:#9FB0C8;font-size:12px}
main{max-width:1060px;margin:0 auto;padding:22px 26px 60px}
.grid{display:grid;grid-template-columns:repeat(5,1fr);gap:12px;margin-bottom:22px}
@media(max-width:860px){.grid{grid-template-columns:repeat(2,1fr)}}
.card{background:#fff;border:1px solid #E3E8F0;border-radius:11px;padding:15px 17px}
.card .t{font-size:11.5px;color:#7B8699}.card .n{font-size:24px;font-weight:700;color:#0E1F3C}
section{background:#fff;border:1px solid #E3E8F0;border-radius:11px;padding:17px 19px;margin-bottom:16px}
h2{margin:0 0 12px;font-size:14px;color:#0E1F3C}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #EEF1F6}
th{color:#7B8699;font-weight:600;font-size:11.5px}
th.num,td.num{text-align:right;font-variant-numeric:tabular-nums}
.bars{display:flex;align-items:flex-end;gap:2px;height:58px;margin-top:6px}
.bars i{flex:1;background:#1F62D8;border-radius:2px 2px 0 0;min-width:2px}
.axis{display:flex;justify-content:space-between;color:#9AA5B8;font-size:11px;margin-top:4px}
.note{background:#F4F7FC;border-left:3px solid #1F62D8;border-radius:0 7px 7px 0;
 padding:10px 13px;font-size:12px;color:#44506A;margin-top:12px}
.range{margin-top:10px;display:flex;flex-wrap:wrap;gap:8px;align-items:center}
.range a{display:inline-block;padding:3px 11px;border-radius:999px;color:#9FB0C8;
 text-decoration:none;font-size:12px;border:1px solid #2A3E63}
.range a.on{background:#3DE0E8;color:#0E1F3C;border-color:#3DE0E8;font-weight:600}
.range form{display:flex;gap:6px;align-items:center;margin-left:6px}
.range input{padding:3px 7px;border-radius:6px;border:1px solid #2A3E63;background:#15294A;
 color:#EAF2FF;font-size:12px}
.range button{padding:4px 12px;border-radius:999px;border:0;background:#EAF2FF;color:#0E1F3C;
 font-size:12px;font-weight:600;cursor:pointer}
.scroll{max-height:520px;overflow:auto}
.scroll th{position:sticky;top:0;background:#fff;z-index:1}
tr.now td{background:#F2FBFC;font-weight:600}
tr.zero td{color:#AEB7C6}
a.csv{font-size:12px;color:#1F62D8}
</style></head><body>
<header><h1>SkillGuard — admin</h1>
<p>${esc(since)} ~ ${esc(until)} (${daily.length}일) · ${new Date().toISOString().replace("T", " ").slice(0, 16)} UTC 기준</p>
<div class="range">${[7, 30, 90, 180].map(quick).join("")}
  <form method="get" action="/admin">
    <input type="hidden" name="key" value="${esc(key)}">
    <input type="date" name="from" value="${esc(since)}">
    <input type="date" name="to" value="${esc(until)}">
    <button type="submit">보기</button>
  </form>
</div></header>
<main>
<div class="grid">
  <div class="card"><div class="t">홈페이지 방문</div><div class="n">${vwTot[0]?.n ?? 0}</div></div>
  <div class="card"><div class="t">방문자(중복 제외)</div><div class="n">${vuTot[0]?.n ?? 0}</div></div>
  <div class="card"><div class="t">내려받기</div><div class="n">${dlTot[0]?.n ?? 0}</div></div>
  <div class="card"><div class="t">오늘 돌아간 PC</div><div class="n">${dau[0]?.n ?? 0}</div></div>
  <div class="card"><div class="t">30일 돌아간 PC</div><div class="n">${mau[0]?.n ?? 0}</div></div>
</div>

<section><h2>날짜별 <a class="csv" href="${csvUrl}">CSV로 받기</a></h2>
<div class="scroll"><table>
<tr><th>날짜</th><th class="num">방문</th><th class="num">방문자</th><th class="num">내려받기</th><th class="num">업데이트 확인</th><th class="num">돌아간 PC</th></tr>
${daily.map(r => {
  const z = r.vw + r.vu + r.dl + r.ping + r.seen === 0;
  return `<tr class="${r.day === today() ? "now" : (z ? "zero" : "")}"><td>${esc(r.day)}</td>` +
    `<td class="num">${r.vw}</td><td class="num">${r.vu}</td><td class="num">${r.dl}</td>` +
    `<td class="num">${r.ping}</td><td class="num">${r.seen}</td></tr>`;
}).join("")}
</table></div>
<div class="note">UTC 기준 날짜입니다 — 한국 시간으로는 오전 9시에 날짜가 바뀝니다.
‘방문’은 페이지가 열린 횟수, ‘방문자’는 그날의 서로 다른 브라우저 수입니다.
‘돌아간 PC’는 그날 한 번이라도 업데이트를 확인한 서로 다른 PC 수로, 실제로 쓰이고 있다는 뜻입니다.</div></section>

<section><h2>홈페이지 방문, 날짜별</h2>
<div class="bars">${spark(vwByDay, "n")}</div>${axis(vwByDay)}</section>

<section><h2>유입 경로</h2>
<table><tr><th>어디서</th><th class="num">방문</th></tr>${rows(byRef, ["ref", "n"])}</table>
<div class="note">주소의 도메인만 받습니다. 어떤 글에서 왔는지는 받지 않습니다.</div></section>

<section><h2>돌아간 PC, 날짜별</h2>
<div class="bars">${spark(seenByDay, "n")}</div>${axis(seenByDay)}
<div class="note">내려받기만 하고 안 쓰면 여기엔 안 잡힙니다. 이게 진짜 사용자 수입니다.</div></section>

<section><h2>내려받기, 날짜별</h2>
<div class="bars">${spark(dlByDay, "n")}</div>${axis(dlByDay)}</section>

<section><h2>쓰이고 있는 프로그램 버전</h2>
<table><tr><th>버전</th><th class="num">확인 횟수</th></tr>${rows(byVer, ["ver", "n"])}</table></section>

<section><h2>가지고 있는 위험 정보 버전</h2>
<table><tr><th>위험 정보</th><th class="num">확인 횟수</th></tr>${rows(byFeed, ["feed", "n"])}</table></section>

<section><h2>국가</h2>
<table><tr><th>국가</th><th class="num">확인 횟수</th></tr>${rows(byCc, ["cc", "n"])}</table></section>

<div class="note"><b>이 서버가 담는 것:</b> 날짜, 프로그램 버전, 위험 정보 버전, 국가, 유입 도메인, 그리고 횟수.
설치 식별자는 월마다, 방문자 구분값은 날마다 바뀌는 소금으로 해시해 넣습니다.
방문자 구분값은 접속 주소와 브라우저 종류로 만들지만 <b>원본은 저장하지 않고</b>,
날이 바뀌면 같은 사람도 다른 값이 되어 날짜를 넘겨 따라다닐 수 없습니다.
브라우저에는 아무것도 저장하지 않으므로 쿠키 동의가 필요 없습니다.
<b>도시·좌표·파일 경로·검사 내용은 담지 않습니다.</b></div>
</main></body></html>`, { headers: { "Content-Type": "text/html; charset=utf-8" } });
}

async function adminCsv(env, url) {
  const key = url.searchParams.get("key") || "";
  if (!env.ADMIN_KEY || key !== env.ADMIN_KEY) return new Response("Not found", { status: 404 });
  const isDay = s => /^\d{4}-\d{2}-\d{2}$/.test(s || "");
  const to = isDay(url.searchParams.get("to")) ? url.searchParams.get("to") : today();
  const from = isDay(url.searchParams.get("from")) ? url.searchParams.get("from")
             : new Date(Date.parse(to) - 29 * 86400000).toISOString().slice(0, 10);
  const q = async (sql) => (await env.DB.prepare(sql).bind(from, to).all()).results || [];
  const [vw, vu, dl, pg, sn] = await Promise.all([
    q(`SELECT day, SUM(n) n FROM visit WHERE day BETWEEN ? AND ? GROUP BY day`),
    q(`SELECT day, COUNT(DISTINCT h) n FROM vseen WHERE day BETWEEN ? AND ? GROUP BY day`),
    q(`SELECT day, SUM(n) n FROM dl WHERE day BETWEEN ? AND ? GROUP BY day`),
    q(`SELECT day, SUM(n) n FROM ping WHERE day BETWEEN ? AND ? GROUP BY day`),
    q(`SELECT day, COUNT(DISTINCT h) n FROM seen WHERE day BETWEEN ? AND ? GROUP BY day`),
  ]);
  const m = rs => { const o = {}; for (const r of rs) o[r.day] = r.n; return o; };
  const [a, b, c, d, e] = [m(vw), m(vu), m(dl), m(pg), m(sn)];
  let out = "day,visits,visitors,downloads,update_checks,active_pcs\n";
  for (let t = Date.parse(from); t <= Date.parse(to); t += 86400000) {
    const k = new Date(t).toISOString().slice(0, 10);
    out += `${k},${a[k] || 0},${b[k] || 0},${c[k] || 0},${d[k] || 0},${e[k] || 0}\n`;
  }
  return new Response(out, { headers: {
    "Content-Type": "text/csv; charset=utf-8",
    "Content-Disposition": `attachment; filename="skillguard-${from}_${to}.csv"`,
  }});
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname.replace(/\/+$/, "") || "/";

    if (req.method === "OPTIONS") return new Response(null, { headers: CORS });

    // 위험 정보 — 받아가면서 세어진다
    if (p === "/data/index.json" || p === "/data/feed.json") {
      if (p.endsWith("index.json")) {
        // 확인만 해도 '돌고 있다' 는 뜻이다. feed.json 은 바뀐 경우에만 받으므로 세지 않는다.
        try {
          await countPing(env, req, url.searchParams.get("v"), url.searchParams.get("f"));
        } catch (e) { /* 집계 실패가 배포를 막아서는 안 된다 */ }
      }
      return serveData(env, req, p.split("/").pop());
    }

    // 홈페이지 내려받기 클릭
    if (p === "/hit" && req.method === "POST") {
      try {
        let b = {};
        try { b = await req.json(); } catch (e) {}
        const cc = (req.headers.get("cf-ipcountry") || "").slice(0, 2).toUpperCase();
        await bump(env.DB,
          `INSERT INTO dl(day,ver,cc,n) VALUES(?,?,?,1)
           ON CONFLICT(day,ver,cc) DO UPDATE SET n = n + 1`,
          [today(), clean(b.version), clean(cc, 2)]);
      } catch (e) { /* 조용히 넘어간다 */ }
      return json({ ok: true });
    }

    // 홈페이지 방문
    if (p === "/v" && req.method === "POST") {
      try {
        let b = {};
        try { b = await req.json(); } catch (e) {}
        await countVisit(env, req, b);
      } catch (e) { /* 집계 실패가 페이지를 막아서는 안 된다 */ }
      return json({ ok: true });
    }

    if (p === "/admin") return adminPage(env, url);
    if (p === "/admin.csv") return adminCsv(env, url);

    if (p === "/health") return json({ ok: true, at: new Date().toISOString() });

    return new Response("Not found", { status: 404 });
  },

  // 오래된 기록은 스스로 지운다. 필요 이상으로 들고 있지 않는다.
  async scheduled(_evt, env) {
    const cut = new Date(Date.now() - 400 * 86400000).toISOString().slice(0, 10);
    await env.DB.prepare(`DELETE FROM seen WHERE day < ?`).bind(cut).run();
    await env.DB.prepare(`DELETE FROM dl   WHERE day < ?`).bind(cut).run();
    await env.DB.prepare(`DELETE FROM ping WHERE day < ?`).bind(cut).run();
    await env.DB.prepare(`DELETE FROM visit WHERE day < ?`).bind(cut).run();
    await env.DB.prepare(`DELETE FROM vseen WHERE day < ?`).bind(cut).run();
  },
};
