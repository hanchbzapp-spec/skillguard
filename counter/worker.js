/* SkillGuard 집계 서버 (Cloudflare Workers + D1).
 *
 * 하는 일 세 가지.
 *   1. 위험 정보(index.json / feed.json)를 내보내면서, 받아간 횟수를 센다
 *      — 클라이언트가 어차피 하루 한 번 받아가므로 별도 통신이 필요 없다.
 *   2. 홈페이지의 내려받기 클릭을 센다.
 *   3. 운영자용 대시보드를 보여준다.
 *   4. 격리 창에서 '제보하기' 를 고른 건을 받는다 — 그 한 건의 탐지 기록과,
 *      '사용 금지' 였다면 의심 파일 사본.
 *
 * 담지 않는 것: IP 주소, 도시·좌표, 사용자 이름, 전체 경로, 제보하지 않은 검사 내용.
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

/* ── 제보 ──────────────────────────────────────────────────
 * 누구나 부를 수 있는 주소다. 들어온 값은 하나도 믿지 않는다 —
 * 정해진 모양만 남기고, 양을 제한하고, 화면에 낼 때는 전부 글자로만 낸다. */
const REPORT_MAX = 700 * 1024, PER_SENDER = 40, PER_DAY = 3000;
const FILE_DAYS = 90;
const VERDICTS = { "사용 금지": "block", "확인 후 사용": "check", "검토 권장": "review" };
const VERDICT_KO = { block: "사용 금지", check: "확인 후 사용", review: "검토 권장" };

// 제어 문자와 글자 방향을 뒤집는 문자를 뺀다. 이름으로 화면을 속이지 못하게.
const line = (s, max) => String(s == null ? "" : s)
  .replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g, "").slice(0, max);
const ids = v => (Array.isArray(v) ? v : []).map(String)
  .filter(x => /^[A-Z]{2,4}-\d{2}$/.test(x)).slice(0, 30).join(",");

async function readCapped(req, max) {
  if (Number(req.headers.get("content-length") || 0) > max) return null;
  const rd = req.body && req.body.getReader();
  if (!rd) return "";
  const parts = []; let n = 0;
  for (;;) {
    const { done, value } = await rd.read();
    if (done) break;
    n += value.length;
    if (n > max) { await rd.cancel(); return null; }
    parts.push(value);
  }
  return new TextDecoder().decode(await new Blob(parts).arrayBuffer());
}

async function takeReport(env, req) {
  const raw = await readCapped(req, REPORT_MAX);
  if (raw === null) return json({ ok: false, error: "too large" }, 413);
  let b = null;
  try { b = JSON.parse(raw); } catch (e) {}
  const it = b && b.item;
  if (!it || typeof it !== "object" || b.schema !== "skillguard-submit/1" || !VERDICTS[it.verdict] || !line(it.name, 80).trim())
    return json({ ok: false, error: "bad request" }, 400);

  const day = today(), salt = env.SALT || "";
  // 접속 주소는 그날의 소금으로 해시해 '한 사람이 너무 많이 보내는지' 만 센다. 이틀 뒤 지운다.
  const who = await hash("rl|" + (req.headers.get("cf-connecting-ip") || "") + "|" + day + "|" + salt);
  const used = await env.DB.prepare(
    `INSERT INTO rlimit(day,h,n) VALUES(?,?,1) ON CONFLICT(day,h) DO UPDATE SET n = n + 1 RETURNING n`)
    .bind(day, who).first("n");
  if (used > PER_SENDER) return json({ ok: false, error: "too many" }, 429);
  const all = await env.DB.prepare(`SELECT COUNT(*) n FROM report WHERE day=?`).bind(day).first("n");
  if (all >= PER_DAY) return json({ ok: false, error: "too many" }, 429);

  // 업데이트 확인(seen)과 이어 볼 수 없도록 다른 머리말로 해시한다.
  const dev = clean(b.device, 64);
  const h = dev ? await hash("r|" + dev + "|" + month() + "|" + salt) : who;

  // 파일 사본. '사용 금지' 일 때만 받고, 같은 내용은 한 번만 둔다.
  let sample = "";
  const files = it.verdict === "사용 금지" && Array.isArray(b.files) ? b.files.slice(0, 8)
    .filter(f => f && typeof f.text === "string" && f.text)
    .map(f => ({ name: line(f.name, 160), text: f.text.slice(0, 70000), cut: !!f.cut })) : [];
  const stmts = [];
  if (files.length) {
    const body = JSON.stringify(files);
    sample = await hash("s|" + body);
    stmts.push(env.DB.prepare(`INSERT OR IGNORE INTO sample(k,day,body) VALUES(?,?,?)`).bind(sample, day, body));
  }
  const cc = (req.headers.get("cf-ipcountry") || "").slice(0, 2).toUpperCase();
  const score = Math.max(0, Math.min(9999, parseInt(it.score, 10) || 0));
  stmts.push(env.DB.prepare(
    `INSERT INTO report(day,at,h,name,kind,ver,verdict,score,rules,known,fp,sample,app,feed,os,cc)
     VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
     ON CONFLICT(h,name,fp) DO UPDATE SET sample = CASE WHEN excluded.sample<>'' THEN excluded.sample ELSE report.sample END`)
    .bind(day, new Date().toISOString().slice(0, 16).replace("T", " "), h,
      line(it.name, 80), clean(it.kind, 24), line(it.version, 40), VERDICTS[it.verdict], score,
      ids(it.rules), (Array.isArray(it.known) ? it.known : []).slice(0, 10).map(x => line(x, 80)).join(", "),
      clean(it.fingerprint, 64), sample, clean(b.app, 20), clean(b.feed, 24), clean(b.os, 12), clean(cc, 2)));
  await env.DB.batch(stmts);
  return json({ ok: true });
}

/* 대시보드의 제보 부분. 표가 아직 없으면(schema.sql 을 안 돌렸으면) 그 사실만 알린다. */
async function reportSection(env, url, since, until, esc, spark, axis) {
  const q = async (sql, ...a) => (await env.DB.prepare(sql).bind(...a).all()).results || [];
  const R = [since, until], W = "WHERE day BETWEEN ? AND ?";
  let tot, top, byDay, recent, ruleRows;
  try {
    [tot, top, byDay, recent, ruleRows] = await Promise.all([
      q(`SELECT COUNT(*) n, COUNT(DISTINCT h) pc, COALESCE(SUM(verdict='block'),0) bad,
           COALESCE(SUM(known=''),0) fresh FROM report ${W}`, ...R),
      q(`SELECT name, kind, COUNT(*) n, COUNT(DISTINCT h) pc, MAX(verdict='block') bad, MAX(known) known,
           COUNT(DISTINCT fp) vars, MAX(at) last FROM report ${W}
         GROUP BY name, kind ORDER BY pc DESC, n DESC LIMIT 50`, ...R),
      q(`SELECT day, COUNT(*) n FROM report ${W} GROUP BY day ORDER BY day`, ...R),
      q(`SELECT r.*, s.k IS NOT NULL has FROM report r LEFT JOIN sample s ON s.k = r.sample
         WHERE r.day BETWEEN ? AND ? ORDER BY r.id DESC LIMIT 200`, ...R),
      q(`SELECT rules, COUNT(*) n FROM report ${W} GROUP BY rules`, ...R),
    ]);
  } catch (e) {
    return `<section><h2>유저 제보</h2><div class="note">제보 표가 아직 없습니다. <b>schema.sql</b> 을 한 번 실행하면 켜집니다.</div></section>`;
  }
  const tally = {};
  for (const r of ruleRows) for (const x of String(r.rules || "").split(",")) if (x) tally[x] = (tally[x] || 0) + r.n;
  const link = (path, set) => {
    const u = new URL(url); u.pathname = path; u.search = "";
    u.searchParams.set("key", url.searchParams.get("key") || "");
    for (const k in set) u.searchParams.set(k, set[k]);
    return esc(u.pathname + u.search);
  };
  const none = n => `<tr><td colspan="${n}">아직 제보가 없습니다</td></tr>`;
  const v = x => `<b class="v-${esc(x)}">${esc(VERDICT_KO[x] || x)}</b>`;
  return `
<section><h2>유저 제보 <a class="csv" href="${link("/admin-reports.csv", { from: since, to: until })}">CSV로 받기</a></h2>
<div class="grid four">
  <div class="card"><div class="t">제보</div><div class="n">${tot[0]?.n ?? 0}</div></div>
  <div class="card"><div class="t">제보한 PC</div><div class="n">${tot[0]?.pc ?? 0}</div></div>
  <div class="card"><div class="t">사용 금지 판정</div><div class="n">${tot[0]?.bad ?? 0}</div></div>
  <div class="card"><div class="t">위험 목록에 없던 것</div><div class="n">${tot[0]?.fresh ?? 0}</div></div>
</div>
<div class="bars">${spark(byDay, "n")}</div>${axis(byDay)}
<div class="note">유저가 격리할 때 ‘제보하기’를 고른 건만 들어옵니다. 전체 차단 수가 아닙니다.
‘제보한 PC’는 달이 바뀌면 같은 PC도 새로 셉니다.</div></section>

<section><h2>많이 제보된 항목</h2><div class="scroll"><table>
<tr><th>이름</th><th>종류</th><th>판정</th><th>위험 목록</th><th class="num">PC</th><th class="num">제보</th><th class="num">내용 종류</th><th>마지막</th></tr>
${top.map(r => `<tr><td>${esc(r.name)}</td><td>${esc(r.kind)}</td><td>${r.bad ? v("block") : "확인 필요"}</td>` +
  `<td>${r.known ? esc(r.known) : "<b>없음</b>"}</td><td class="num">${r.pc}</td><td class="num">${r.n}</td>` +
  `<td class="num">${r.vars}</td><td>${esc(r.last)}</td></tr>`).join("") || none(8)}
</table></div>
<div class="note"><b>위험 목록 ‘없음’ + 여러 PC</b> 가 다음 업데이트의 1순위 후보입니다.
제보는 누구나 보낼 수 있으므로, 파일을 직접 확인하기 전에는 목록에 올리지 마세요.</div></section>

<section><h2>많이 걸린 규칙</h2><table><tr><th>규칙</th><th class="num">제보</th></tr>
${Object.entries(tally).sort((a, b) => b[1] - a[1]).slice(0, 15)
  .map(([k, n]) => `<tr><td>${esc(k)}</td><td class="num">${n}</td></tr>`).join("") || none(2)}</table></section>

<section><h2>최근 제보 (200건까지)</h2><div class="scroll"><table>
<tr><th>시각(UTC)</th><th>이름</th><th>버전</th><th>판정</th><th class="num">점수</th><th>규칙</th><th>국가</th><th>파일</th></tr>
${recent.map(r => `<tr><td>${esc(r.at)}</td><td>${esc(r.name)}</td><td>${esc(r.ver)}</td><td>${v(r.verdict)}</td>` +
  `<td class="num">${r.score}</td><td>${esc(String(r.rules).replace(/,/g, ", "))}</td><td>${esc(r.cc)}</td>` +
  `<td>${r.has ? `<a href="${link("/admin/sample", { k: r.sample })}">보기</a>` : (r.sample ? "기한 지남" : "–")}</td></tr>`).join("") || none(8)}
</table></div>
<div class="note">파일은 글자로만 보여 주고 실행되지 않습니다. 사본은 ${FILE_DAYS}일 뒤 지워집니다.</div></section>`;
}

const isAdmin = (env, url) => !!env.ADMIN_KEY && url.searchParams.get("key") === env.ADMIN_KEY;

/* 의심 파일 보기. 악성일 수 있는 글이라 text/plain 으로만 내고 브라우저가 해석하지 못하게 한다. */
async function adminSample(env, url) {
  if (!isAdmin(env, url)) return new Response("Not found", { status: 404 });
  const r = await env.DB.prepare(`SELECT body FROM sample WHERE k=?`).bind(clean(url.searchParams.get("k"), 40)).first();
  if (!r) return new Response("Not found", { status: 404 });
  const out = JSON.parse(r.body).map(f => `===== ${f.name}${f.cut ? " (앞부분만)" : ""} =====\n${f.text}`).join("\n\n");
  return new Response("[주의] 악성일 수 있는 내용입니다. 붙여넣어 실행하거나 AI 에게 그대로 읽히지 마세요.\n\n" + out, { headers: {
    "Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'; sandbox", "Referrer-Policy": "no-referrer", "Cache-Control": "no-store" } });
}

async function adminReportsCsv(env, url) {
  if (!isAdmin(env, url)) return new Response("Not found", { status: 404 });
  const day = s => /^\d{4}-\d{2}-\d{2}$/.test(s || "");
  const to = day(url.searchParams.get("to")) ? url.searchParams.get("to") : today();
  const from = day(url.searchParams.get("from")) ? url.searchParams.get("from") : "2026-01-01";
  const cols = ["at", "name", "kind", "ver", "verdict", "score", "rules", "known", "fp", "sample", "app", "feed", "os", "cc"];
  const rs = (await env.DB.prepare(`SELECT ${cols.join(",")} FROM report WHERE day BETWEEN ? AND ? ORDER BY id`)
    .bind(from, to).all()).results || [];
  // = + - @ 로 시작하는 칸은 엑셀이 수식으로 실행한다. 남이 보낸 값이므로 막는다.
  const cell = x => { const s = String(x == null ? "" : x); return `"${(/^[=+\-@\t\r]/.test(s) ? "'" + s : s).replace(/"/g, '""')}"`; };
  return new Response("\ufeff" + [cols.join(","), ...rs.map(r => cols.map(c => cell(r[c])).join(","))].join("\n") + "\n", { headers: {
    "Content-Type": "text/csv; charset=utf-8", "Cache-Control": "no-store",
    "Content-Disposition": `attachment; filename="skillguard-reports-${from}_${to}.csv"` } });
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

  const reports = await reportSection(env, url, since, until, esc, spark, axis);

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
.grid.four{grid-template-columns:repeat(4,1fr);margin-bottom:12px}
@media(max-width:860px){.grid.four{grid-template-columns:repeat(2,1fr)}}
td{overflow-wrap:anywhere}.v-block{color:#BF2600}.v-check{color:#A85B00}.v-review{color:#0747A6}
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

${reports}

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
<b>도시·좌표·전체 경로는 담지 않습니다.</b> 검사 내용은 유저가 직접 제보한 건만 들어옵니다.</div>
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

    // 격리하면서 고른 제보
    if (p === "/report" && req.method === "POST") {
      try { return await takeReport(env, req); }
      catch (e) { return json({ ok: false, error: "not ready" }, 503); }
    }

    if (p === "/admin/sample") return adminSample(env, url);
    if (p === "/admin-reports.csv") return adminReportsCsv(env, url);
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
    const ago = n => new Date(Date.now() - n * 86400000).toISOString().slice(0, 10);
    await env.DB.prepare(`DELETE FROM report WHERE day < ?`).bind(cut).run();
    await env.DB.prepare(`DELETE FROM sample WHERE day < ?`).bind(ago(FILE_DAYS)).run();
    await env.DB.prepare(`DELETE FROM rlimit WHERE day < ?`).bind(ago(2)).run();
  },
};
