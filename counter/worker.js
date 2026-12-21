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
  const days = Math.min(parseInt(url.searchParams.get("days") || "30", 10) || 30, 180);
  const since = new Date(Date.now() - days * 86400000).toISOString().slice(0, 10);
  const q = async (sql, ...a) => (await env.DB.prepare(sql).bind(...a).all()).results || [];

  const [dlTot, pingTot, dau, mau, byDay, byVer, byFeed, byCc, dlByDay] = await Promise.all([
    q(`SELECT COALESCE(SUM(n),0) n FROM dl WHERE day>=?`, since),
    q(`SELECT COALESCE(SUM(n),0) n FROM ping WHERE day>=?`, since),
    q(`SELECT COUNT(*) n FROM seen WHERE day=?`, today()),
    q(`SELECT COUNT(DISTINCT h) n FROM seen WHERE day>=?`,
      new Date(Date.now() - 30 * 86400000).toISOString().slice(0, 10)),
    q(`SELECT day, COUNT(DISTINCT h) n FROM seen WHERE day>=? GROUP BY day ORDER BY day`, since),
    q(`SELECT ver, SUM(n) n FROM ping WHERE day>=? GROUP BY ver ORDER BY n DESC`, since),
    q(`SELECT feed, SUM(n) n FROM ping WHERE day>=? GROUP BY feed ORDER BY n DESC LIMIT 12`, since),
    q(`SELECT cc, SUM(n) n FROM ping WHERE day>=? AND cc<>'' GROUP BY cc ORDER BY n DESC LIMIT 25`, since),
    q(`SELECT day, SUM(n) n FROM dl WHERE day>=? GROUP BY day ORDER BY day`, since),
  ]);

  const esc = s => String(s == null ? "" : s)
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const rows = (rs, cols) => rs.length
    ? rs.map(r => "<tr>" + cols.map(c => `<td>${esc(r[c])}</td>`).join("") + "</tr>").join("")
    : `<tr><td colspan="${cols.length}">no data yet</td></tr>`;

  const spark = (rs, key) => {
    if (!rs.length) return "";
    const max = Math.max(...rs.map(r => r[key])) || 1;
    return rs.map(r =>
      `<i title="${esc(r.day)}: ${r[key]}" style="height:${Math.round(r[key] / max * 54) + 2}px"></i>`
    ).join("");
  };

  return new Response(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex,nofollow">
<title>SkillGuard — admin</title><style>
*{box-sizing:border-box}body{margin:0;background:#F7F9FC;color:#1A2433;
 font:14px/1.6 Inter,-apple-system,"Segoe UI",sans-serif}
header{background:#0E1F3C;color:#fff;padding:18px 26px}
header h1{margin:0;font-size:17px}header p{margin:4px 0 0;color:#9FB0C8;font-size:12px}
main{max-width:1000px;margin:0 auto;padding:22px 26px 60px}
.grid{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin-bottom:22px}
@media(max-width:760px){.grid{grid-template-columns:repeat(2,1fr)}}
.card{background:#fff;border:1px solid #E3E8F0;border-radius:11px;padding:15px 17px}
.card .t{font-size:11.5px;color:#7B8699}.card .n{font-size:24px;font-weight:700;color:#0E1F3C}
section{background:#fff;border:1px solid #E3E8F0;border-radius:11px;padding:17px 19px;margin-bottom:16px}
h2{margin:0 0 12px;font-size:14px;color:#0E1F3C}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{text-align:left;padding:7px 9px;border-bottom:1px solid #EEF1F6}
th{color:#7B8699;font-weight:600;font-size:11.5px}
.bars{display:flex;align-items:flex-end;gap:2px;height:58px;margin-top:6px}
.bars i{flex:1;background:#1F62D8;border-radius:2px 2px 0 0;min-width:2px}
.note{background:#F4F7FC;border-left:3px solid #1F62D8;border-radius:0 7px 7px 0;
 padding:10px 13px;font-size:12px;color:#44506A;margin-top:12px}
</style></head><body>
<header><h1>SkillGuard — admin</h1><p>last ${days} days · generated ${new Date().toISOString().replace("T", " ").slice(0, 16)} UTC</p></header>
<main>
<div class="grid">
  <div class="card"><div class="t">downloads</div><div class="n">${dlTot[0]?.n ?? 0}</div></div>
  <div class="card"><div class="t">update checks</div><div class="n">${pingTot[0]?.n ?? 0}</div></div>
  <div class="card"><div class="t">active today</div><div class="n">${dau[0]?.n ?? 0}</div></div>
  <div class="card"><div class="t">active 30 days</div><div class="n">${mau[0]?.n ?? 0}</div></div>
</div>

<section><h2>Machines checking in, per day</h2>
<div class="bars">${spark(byDay, "n")}</div>
<div class="note">This is the real usage number. A download that never runs never shows up here.</div></section>

<section><h2>Downloads, per day</h2>
<div class="bars">${spark(dlByDay, "n")}</div></section>

<section><h2>Program versions in use</h2>
<table><tr><th>version</th><th>checks</th></tr>${rows(byVer, ["ver", "n"])}</table>
<div class="note">A version that stops appearing has been upgraded or stopped running.</div></section>

<section><h2>Threat-data versions held</h2>
<table><tr><th>threat data</th><th>checks</th></tr>${rows(byFeed, ["feed", "n"])}</table>
<div class="note">Clients far behind are probably not running — the program refreshes once a day while it sits in the tray.</div></section>

<section><h2>Countries</h2>
<table><tr><th>country</th><th>checks</th></tr>${rows(byCc, ["cc", "n"])}</table></section>

<div class="note"><b>What this server stores:</b> day, program version, threat-data version, country,
and a counter. Install identifiers are hashed with a monthly-rotating salt and the original is never written.
<b>No IP addresses, no city or coordinates, no file paths, no scan contents.</b></div>
</main></body></html>`, { headers: { "Content-Type": "text/html; charset=utf-8" } });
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

    if (p === "/admin") return adminPage(env, url);

    if (p === "/health") return json({ ok: true, at: new Date().toISOString() });

    return new Response("Not found", { status: 404 });
  },

  // 오래된 기록은 스스로 지운다. 필요 이상으로 들고 있지 않는다.
  async scheduled(_evt, env) {
    const cut = new Date(Date.now() - 400 * 86400000).toISOString().slice(0, 10);
    await env.DB.prepare(`DELETE FROM seen WHERE day < ?`).bind(cut).run();
    await env.DB.prepare(`DELETE FROM dl   WHERE day < ?`).bind(cut).run();
    await env.DB.prepare(`DELETE FROM ping WHERE day < ?`).bind(cut).run();
  },
};
