/* SkillGuard 화면.
   검사는 서버(= 기존 엔진)가 하고, 여기서는 보여주기만 한다. */
"use strict";
const TOKEN = document.body.dataset.token;
const $ = (s) => document.querySelector(s);
const VERDICT = {
  "사용 금지":   { cls: "bad",  dots: "●●●", key: "bad"  },
  "확인 후 사용": { cls: "warn", dots: "●●○", key: "warn" },
  "검토 권장":   { cls: "info", dots: "●○○", key: "info" },
  "이상 없음":   { cls: "ok",   dots: "○○○", key: "ok"   },
  "허용함":     { cls: "ok",   dots: "✓",   key: "skip" },
};
const LABEL = { "사용 금지": "사용 금지", "확인 후 사용": "위험 요소 있음",
                "검토 권장": "참고만", "이상 없음": "걸린 것 없음", "허용함": "허용 · 건너뜀" };
// 판정값(열쇠)은 서버와 주고받는 내부 값이라 그대로 둔다. 화면에 나갈 때만 옮긴다.
const label = v => T(LABEL[v] || v);
// 내용에서 찾은 것 가운데 먼저 봐야 하는 것. 판정은 같고 색과 말만 세게 한다.
const ALARM = { cls: "bad", dots: "●●●", key: "warn" };
const look = r => r.alarm ? ALARM : (VERDICT[r.verdict] || VERDICT["이상 없음"]);
const word = r => r.alarm ? T("위험 요소 있음 · 먼저 보세요") : label(r.verdict);
const GROUPNAME = {};
const COUNTS = {};
let picked = null;   // 고른 검사 범위. null 이면 이 PC 전체
let pickedPath = "";   // 사람이 고른 폴더·파일 경로
let pickedKind = "";   // "dir" 또는 "file"
let rows = [], cursor = 0, timer = null, filter = null, selected = -1, startedAt = 0;

const api = (p, opt) => fetch(p + (p.includes("?") ? "&" : "?") + "t=" + TOKEN,
  Object.assign({ headers: { "Content-Type": "application/json", "X-SG-Token": TOKEN } }, opt || {}))
  .then(r => r.json());

/* 화면에 박혀 있는 한국어를 먼저 영어로 바꾼다.
   다른 그리기보다 앞서야 깜빡임이 없다. */
applyLang();

/* ── 시작 ── */
api("/api/state").then(s => {
  $("#c-all").textContent = s.total;
  $("#sub-count").textContent = s.total;
  drawDrives(s.drives);
  const box = $("#navgroups");
  s.groups.forEach(g => {
    GROUPNAME[g.id] = g.name;
    const n = s.counts[g.id] || 0;
    COUNTS[g.id] = n;
    const b = document.createElement("button");
    b.className = "nav"; b.dataset.group = g.id;
    b.innerHTML = `<span></span><b></b>`;
    b.firstChild.textContent = g.name;
    b.lastChild.textContent = n;
    if (!n) b.disabled = true;
    b.onclick = () => pick(g.id);
    box.appendChild(b);
  });
  COUNTS[""] = s.total;

  // 버전과 마지막 갱신일
  $("#v-app").textContent = s.app_version || "–";
  $("#v-feed").textContent = s.feed_version
    ? (s.feed_at ? TF("위험 정보 {ver} · {at}", { ver: s.feed_version, at: s.feed_at })
                 : TF("위험 정보 {ver}", { ver: s.feed_version }))
    : T("위험 정보 아직 안 받음");
  showUpdate(s.update || {});
  showWatch(s.watch || {});
}).catch(() => {});

/* 메뉴를 누르면 '어디를 검사할지' 만 정한다.
   실제 검사는 검사 버튼을 눌러야 시작한다 —
   누르자마자 드라이브 전체를 훑기 시작하면 되돌릴 방법이 없다. */
function pick(group) {
  picked = group; pickedPath = ""; pickedKind = "";
  markNav(group === null ? "#nav-all" : `nav .nav[data-group="${group}"]`);
  const isAll = !group;
  const name = isAll ? T("이 PC 전체") : (GROUPNAME[group] || "");
  $("#empty-title").textContent = isAll
    ? T("아직 검사하지 않았습니다") : TF("{name} 검사", { name });
  $("#btn-scan-label").textContent = isAll ? T("이 PC 전체 검사") : TF("{name} 검사", { name });
  $("#sub-count").textContent = COUNTS[group || ""] ?? "–";
  $("#empty-sub").lastChild.textContent = isAll
    ? T("개 대상 · 드라이브 전체 훑기") : T("개 대상");
  $("#btn-scan-quick").classList.toggle("hide", !isAll);
  // 드라이브 고르기는 'PC 전체' 일 때만 의미가 있다.
  $("#drivebox").classList.toggle("hide", !isAll || DRIVES.length < 2);
  show("empty");
}

$("#btn-scan-deep").onclick = () => startScan(picked, !picked);
$("#btn-scan-quick").onclick = () => startScan(null, false);
$("#nav-all").onclick = () => pick(null);
$("#btn-again").onclick = () => show("empty");
$("#btn-stop").onclick = () => api("/api/stop", { method: "POST" });
$("#btn-report").onclick = $("#btn-report2").onclick = () => {
  api("/api/report", { method: "POST" }).then(() => {
    $("#btn-report2").classList.remove("flash");
  });
};

function show(which) {
  ["empty", "running", "results", "settings", "vault"].forEach(id =>
    $("#" + id).classList.toggle("hide", id !== which));
}


/* 검사할 드라이브 고르기.
   디스크가 여러 개인 PC 에서 전체 훑기는 오래 걸린다. 어디를 볼지
   사람이 정할 수 있어야 한다. 하나뿐이면 상자를 아예 숨긴다. */
let DRIVES = [];

function gb(n) {
  if (!n) return "";
  return Math.round(n / 1073741824) + " GB";
}

function drawDrives(list) {
  if (!Array.isArray(list)) return;
  const same = list.length === DRIVES.length &&
    list.every((d, i) => d.path === DRIVES[i].path);
  DRIVES = list;
  const box = $("#drivelist");
  if (same && box.children.length) return;   // 다시 그리면 체크가 풀린다
  box.innerHTML = "";
  list.forEach((d, i) => {
    const row = document.createElement("label");
    row.className = "drv";
    const cb = document.createElement("input");
    cb.type = "checkbox"; cb.value = d.path; cb.checked = true;
    const name = document.createElement("span");
    name.textContent = d.label || d.path;
    const cap = document.createElement("span");
    cap.className = "cap";
    cap.textContent = d.total ? TF("여유 {free} / {total}",
      { free: gb(d.free), total: gb(d.total) }) : "";
    row.append(cb, name, cap);
    box.appendChild(row);
  });
  $("#drivebox").classList.toggle("hide", list.length < 2 || !!picked);
}

function chosenDrives() {
  const boxes = Array.from($("#drivelist").querySelectorAll("input"));
  const on = boxes.filter(b => b.checked).map(b => b.value);
  // 전부 고른 것과 아무것도 안 고른 것은 같다 — 서버가 전체를 본다
  if (!on.length || on.length === boxes.length) return null;
  return on;
}

function startScan(group, deep) {
  rows = []; cursor = 0; filter = null; selected = -1; startedAt = Date.now();
  $("#list").innerHTML = "";
  $("#detail").innerHTML = `<p class="muted">${T("항목을 고르면 여기에 자세히 나옵니다.")}</p>`;
  $("#p-fill").style.width = "0"; $("#p-note").textContent = "";
  ["t-bad", "t-warn", "t-info", "t-ok"].forEach(i => $("#" + i).textContent = "0");
  setStep(deep ? 1 : 2);
  $(".track").classList.toggle("idle", !!deep);
  show("running");
  const payload = { group, deep };
  if (pickedPath) { payload.path = pickedPath; payload.pick = pickedKind; }
  if (deep && !group && !pickedPath) {
    const dv = chosenDrives();
    if (dv) payload.drives = dv;
  }
  api("/api/scan", { method: "POST", body: JSON.stringify(payload) })
    .then(() => { clearInterval(timer); timer = setInterval(poll, 350); });
}

function setStep(n) {
  [1, 2, 3].forEach(i => {
    const el = $("#st" + i);
    el.classList.toggle("on", i === n);
    el.classList.toggle("ok", i < n);
  });
}

function poll() {
  api("/api/progress?since=" + cursor).then(p => {
    cursor = p.cursor;
    if (p.rows.length) { rows = rows.concat(p.rows); addRows(p.rows); }
    if (p.phase === "sweep") {
      setStep(1);
      $("#st1").querySelector("em").textContent = TF("폴더 {walked}곳 · {found}개 발견", { walked: p.walked.toLocaleString(), found: p.found });
      $("#p-done").textContent = p.found;
      $("#p-total").textContent = T("개 발견");
      $("#p-eta").textContent = p.zone;
      $(".track").classList.add("idle");
    } else if (p.phase === "scan") {
      setStep(2);
      $("#st1").querySelector("em").textContent = p.found ? TF("완료 · {found}개 발견", { found: p.found }) : T("완료");
      $(".track").classList.remove("idle");
      $("#p-done").textContent = p.done;
      $("#p-total").textContent = " / " + p.total;
      $("#p-fill").style.width = (p.total ? (p.done / p.total * 100) : 0) + "%";
      if (p.done > 3 && p.total > p.done) {
        const per = (Date.now() - startedAt) / p.done;
        const left = Math.round(per * (p.total - p.done) / 1000);
        $("#p-eta").textContent = T("남은 시간 약 ") + (left > 60
          ? Math.round(left / 60) + T("분") : left + T("초"));
      }
    }
    $("#p-where").textContent = p.where || "";
    if (p.note) $("#p-note").textContent = p.note;
    tally();
    if (p.phase === "done") { clearInterval(timer); finish(p); }
  }).catch(() => clearInterval(timer));
}

function tally() {
  const c = { bad: 0, warn: 0, info: 0, ok: 0, skip: 0 };
  rows.forEach(r => { const v = VERDICT[r.verdict]; if (v) c[v.key]++; });
  $("#t-bad").textContent = c.bad; $("#t-warn").textContent = c.warn;
  $("#t-info").textContent = c.info; $("#t-ok").textContent = c.ok;
  return c;
}

function addRows() { /* 결과 화면에서 한 번에 그린다 */ }

function finish(p) {
  setStep(3);
  const c = tally();
  $("#r-sub").textContent =
    TF("{rows}개 대상 · {when} · {sec}초 걸림",
       { rows: rows.length, when: new Date().toLocaleString(), sec: p.elapsed });
  $("#r-title").textContent = c.bad ? T("확인이 필요한 항목이 있습니다") : T("검사를 마쳤습니다");
  const chips = $("#chips"); chips.innerHTML = "";
  mkChip(chips, null, T("전체 ") + rows.length, "all");
  [["사용 금지", "bad"], ["확인 후 사용", "warn"], ["검토 권장", "info"], ["이상 없음", "ok"], ["허용함", "skip"]]
    .forEach(([v, k]) => { if (c[k]) mkChip(chips, v, `${VERDICT[v].dots} ${label(v)} ${c[k]}`, k); });
  draw();
  $("#btn-report").disabled = false; loadVault();
  $("#sidenote").textContent = "";
  $("#btn-report2").classList.add("flash");
  show("results");
}

function mkChip(box, verdict, text, cls) {
  const b = document.createElement("button");
  b.className = "chip " + cls; b.textContent = text;
  b.setAttribute("aria-pressed", String(filter === verdict));
  b.onclick = () => { filter = (filter === verdict) ? null : verdict; finishChips(); draw(); };
  box.appendChild(b);
}
function finishChips() {
  [...$("#chips").children].forEach((b, i) => {
    const v = i === 0 ? null : ["사용 금지", "확인 후 사용", "검토 권장", "이상 없음", "허용함"]
      .filter(x => rows.some(r => r.verdict === x))[i - 1];
    b.setAttribute("aria-pressed", String(filter === v));
  });
}

function draw() {
  const list = $("#list"); list.innerHTML = "";
  const groups = [["user", T("직접 추가"), T("실제로 고른 것 — 여기를 먼저")],
                  ["mixed", T("앱 설정 파일"), T("파일은 앱이 쓰지만 MCP 서버는 내가 넣은 것")],
                  ["vendor", T("제조사 기본"), T("도구를 깔면 딸려오는 것")],
                  ["allowed", T("허용함"), T("내용이 그대로라 검사를 건너뛴 것")]];
  const order = { "사용 금지": 0, "확인 후 사용": 1, "검토 권장": 2, "이상 없음": 3, "허용함": 4 };
  groups.forEach(([tag, name, hint]) => {
    const items = rows.filter(r => r.tag === tag && (!filter || r.verdict === filter))
      .sort((a, b) => (order[a.verdict] - order[b.verdict]) || (!!b.alarm - !!a.alarm) || (b.score - a.score));
    if (!items.length) return;
    const h = document.createElement("div");
    h.className = "gh";
    h.innerHTML = "<span></span><em></em>";
    h.firstChild.textContent = `${name} ${items.length}`;
    h.lastChild.textContent = hint;
    list.appendChild(h);
    items.forEach(r => list.appendChild(mkRow(r)));
  });
  if (!list.children.length)
    list.innerHTML = `<p class="muted">${T("이 조건에 해당하는 항목이 없습니다.")}</p>`;
}

function mkRow(r) {
  const v = look(r);
  const b = document.createElement("button");
  b.className = "row";
  b.setAttribute("aria-selected", String(selected === r.i));
  b.innerHTML = `<span class="v v-${v.cls}"></span>
    <span class="n"><b></b><i></i></span><span class="w"></span><span class="s"></span>`;
  b.querySelector(".v").textContent = `${v.dots} ${word(r)}`;
  b.querySelector("b").textContent = r.name;
  b.querySelector("i").textContent = r.path;
  b.querySelector(".w").textContent = r.who || "—";
  b.querySelector(".s").textContent =
    r.crit || r.high ? TF("치명 {crit} · 높음 {high}", { crit: r.crit, high: r.high })
                     : (r.weak ? TF("참고 {weak}", { weak: r.weak }) : "—");
  b.onclick = () => { selected = r.i; r.allowed ? openAllowed(r) : openDetail(r.i); draw(); };
  return b;
}

function openDetail(i) {
  api("/api/detail?i=" + i).then(d => {
    const v = look(d);
    const el = $("#detail");
    el.innerHTML = "";
    const head = document.createElement("div");
    head.className = "dhead";
    head.innerHTML = `<img src="/static/img/read.png?t=${TOKEN}" alt="">
      <div><div class="v v-${v.cls}" style="font-weight:700;font-size:12.5px"></div><h2></h2></div>`;
    head.querySelector(".v").textContent = `${v.dots} ${word(d)}`;
    head.querySelector("h2").textContent = d.name;
    el.appendChild(head);
    const path = document.createElement("p"); path.className = "dpath";
    path.textContent = d.path; el.appendChild(path);
    if (d.verdict === "사용 금지" || d.verdict === "확인 후 사용") {
      const say = document.createElement("p"); say.className = "say say-" + v.cls;
      say.textContent = d.verdict === "사용 금지"
        ? T("공개 보고된 악성과 일치합니다. 격리를 권합니다.")
        : d.alarm ? T("파일 안에 특히 위험한 내용이 있습니다. 아래 문장을 읽기 전에는 쓰지 마세요.")
                  : T("파일 안에 위험할 수 있는 내용이 적혀 있습니다. 악성이라는 뜻은 아닙니다. 아래 문장을 보고 쓸지 말지 직접 정하세요.");
      el.appendChild(say);
    }

    const meter = document.createElement("div");
    meter.className = "meter";
    meter.innerHTML = `<div class="mrow"><span style="color:var(--muted)">${TF("위험도", {})}</span><b></b></div>
      <div class="mtrack"><div class="mfill"></div></div>
      <div class="mnote">${T("참고용 점수입니다. 쓸지 말지는 아래 내용을 보고 정하세요.")}</div>`;
    meter.querySelector("b").textContent = d.score + T("점");
    const f = meter.querySelector(".mfill");
    f.style.width = Math.min(100, d.score / 60 * 100) + "%";
    f.style.background = `var(--${v.cls})`;
    el.appendChild(meter);

    sec(el, T("언제 돌아가나"), d.entries.map(e => `${e.when} → ${e.what}`));
    sec(el, T("그래서 무슨 일이 생기나"), d.chain);
    sec(el, T("참고"), d.notes);
    sec(el, T("검사하지 못한 항목"), d.gaps);

    if (d.findings.length) {
      const h3 = document.createElement("h3");
      h3.textContent = T("탐지 상세"); el.appendChild(h3);
      d.findings.forEach(fi => {
        const box = document.createElement("div"); box.className = "fi";
        box.innerHTML = `<div class="fh"><span class="sev sev-${fi.sev}"></span>
          <span class="rid"></span><span class="rid"></span></div>
          <div class="fm"></div><div class="fa"></div>`;
        box.querySelector(".sev").textContent = fi.sevName;
        box.querySelectorAll(".rid")[0].textContent = fi.id;
        box.querySelectorAll(".rid")[1].textContent =
          fi.where + (fi.line ? ":" + fi.line : "") + (fi.weak ? " · 증거 약함" : "");
        box.querySelector(".fm").textContent = fi.msg;
        box.querySelector(".fa").textContent = fi.advice;
        if (fi.context) { const pre = document.createElement("pre"); pre.textContent = fi.context; box.appendChild(pre); }
        el.appendChild(box);
      });
    }
    if (d.verdict !== "이상 없음") {
      const act = document.createElement("div"); act.className = "dact";
      const ok = document.createElement("button");
      ok.className = "ghost"; ok.textContent = T("확인했음 · 계속 사용");
      ok.onclick = () => {
        // 확정된 악성은 한 번 더 분명히 묻는다. 결정은 사람이 한다
        const ask = d.confirmed
          ? T("이 항목은 공개 보고된 악성과 일치합니다.\n허용하면 다음 검사부터 알리지 않습니다.\n\n정말 허용할까요?")
          : T("다음 검사부터 이 항목을 건너뜁니다.\n내용이 바뀌거나 새로 악성으로 확정되면 다시 알립니다.\n\n허용할까요?");
        if (!confirm(TF("{name}", { name: d.name }) + "\n\n" + ask)) return;
        api("/api/allow", { method: "POST", body: JSON.stringify({ i }) }).then(r => {
          if (!r.allowed) { alert(r.error || T("허용하지 못했습니다.")); return; }
          const row = rows.find(x => x.i === i);
          if (row) Object.assign(row, { was: row.verdict, verdict: "허용함", tag: "allowed", allowed: r.allowed });
          refresh(); if (row) openAllowed(row);
        });
      };
      const q = document.createElement("button");
      q.className = "danger"; q.textContent = T("격리하기");
      q.onclick = () => askQuarantine(i, d).then(pick => {
        if (!pick) return;
        q.disabled = true; q.textContent = T(pick.report ? "제보하는 중…" : "격리하기");
        api("/api/quarantine", { method: "POST", body: JSON.stringify(Object.assign({ i }, pick)) })
          .then(r => {
            q.textContent = r.moved ? T("격리함으로 옮김") : T("격리 실패");
            if (!r.moved) { if (r.error) alert(r.error); return; }
            ok.remove(); rows = rows.filter(x => x.i !== i); refresh();
            if (!pick.report) return;
            const m = document.createElement("p"); m.className = "setnote";
            m.textContent = r.reported
              ? T("제보를 잘 받았습니다. 확인해서 다음 위험 목록에 쓰겠습니다. 고맙습니다.")
              : T("격리는 됐지만 제보는 보내지 못했습니다.");
            el.appendChild(m);
          });
      });
      if (d.movable) act.appendChild(q);
      else {
        const why = document.createElement("p"); why.className = "setnote";
        why.textContent = T("여러 항목이 함께 든 파일이라 통째로 격리하지 않습니다. 위에 나온 서버 항목만 설정에서 지우세요.");
        el.appendChild(why);
      }
      act.appendChild(ok); el.appendChild(act);
    }
  });
}

/* 격리 창. 제보는 기본으로 꺼져 있고, 고른 그 한 건만 나간다.
   파일이 함께 가는 경우에는 고르기 전에 보이는 자리에 그렇게 적는다. */
function askQuarantine(i, d) {
  return api("/api/draft?i=" + i).catch(() => ({ can: false })).then(p => new Promise(done => {
    const box = $("#qbox"), rep = $("#q-report"), nof = $("#q-nofile"), yes = $("#q-yes");
    const n = p.can ? p.body.files.length : 0;
    rep.checked = nof.checked = false;
    box.querySelector("details").open = false;
    $("#q-title").textContent = TF("{name} 을(를) 격리할까요?", { name: d.name });
    $("#q-ask").classList.toggle("hide", !p.can);
    $("#q-nofile-row").classList.toggle("hide", !n);
    if (p.can) $("#q-why").textContent = d.verdict === "사용 금지"
      ? T("방금 찾은 이 스킬을 지금 다른 누군가도 설치하고 있을지 모릅니다. 제보해 주시면 직접 확인해서, 위험한 것이 맞으면 다음 위험 목록에 올려 다른 사용자에게도 경고하겠습니다.")
      : T("이 항목은 위험한지 아직 분명하지 않습니다. 제보해 주시면 진짜 위험인지, 잘못 걸린 것인지 가려내는 데 쓰겠습니다.");
    const draw = () => {
      const files = n && !nof.checked;
      $("#q-what").textContent = files
        ? TF("보내는 것: 탐지 기록과 의심 파일 사본 {n}개. 키·토큰·사용자 이름은 자동으로 가리지만 놓칠 수 있으니, 보내기 전에 아래 내용을 확인해 주세요.", { n })
        : T("보내는 것: 탐지 기록만. 파일은 보내지 않습니다.");
      yes.textContent = T(rep.checked ? "격리하고 제보하기" : "격리하기");
      if (!p.can) return;
      const b = p.body;
      $("#q-body").textContent = JSON.stringify(Object.assign({}, b, { files: undefined }), null, 2) +
        (files ? b.files.map(f => `\n\n── ${f.name} ──\n${f.text}`).join("") : "");
    };
    rep.onchange = nof.onchange = draw; draw();
    let out = null;
    $("#q-no").onclick = () => box.close();
    yes.onclick = () => { out = { report: rep.checked, files: rep.checked && !!n && !nof.checked }; box.close(); };
    box.onclose = () => done(out);
    box.showModal();
  }));
}

function sec(el, title, items) {
  if (!items || !items.length) return;
  const h = document.createElement("h3"); h.textContent = title; el.appendChild(h);
  const ul = document.createElement("ul");
  items.forEach(t => { const li = document.createElement("li"); li.textContent = t; ul.appendChild(li); });
  el.appendChild(ul);
}


/* ── 허용 · 격리함 ───────────────────────────────────────────
   허용은 '이 이름' 이 아니라 '지금 이 내용' 에 대한 것이다. store.py 참고. */
function refresh() {
  const c = tally();
  const chips = $("#chips"); chips.innerHTML = "";
  if (filter && !rows.some(r => r.verdict === filter)) filter = null;
  mkChip(chips, null, T("전체 ") + rows.length, "all");
  [["사용 금지", "bad"], ["확인 후 사용", "warn"], ["검토 권장", "info"], ["이상 없음", "ok"], ["허용함", "skip"]]
    .forEach(([v, k]) => { if (c[k]) mkChip(chips, v, `${VERDICT[v].dots} ${label(v)} ${c[k]}`, k); });
  draw(); loadVault();
}

function openAllowed(r) {
  const el = $("#detail"); el.innerHTML = "";
  const h = document.createElement("h2"); h.textContent = r.name; el.appendChild(h);
  const p = document.createElement("p"); p.className = "dpath"; p.textContent = r.path; el.appendChild(p);
  const n = document.createElement("p"); n.className = "setnote";
  n.textContent = TF("{at} 에 허용함 · 허용할 때 판정: {was}", { at: r.allowed, was: label(r.was) });
  el.appendChild(n);
  const act = document.createElement("div"); act.className = "dact";
  const b = document.createElement("button"); b.className = "ghost"; b.textContent = T("허용 해제");
  b.onclick = () => api("/api/disallow", { method: "POST", body: JSON.stringify({ path: r.path }) }).then(() => {
    b.disabled = true; b.textContent = T("해제함 — 다음 검사부터 다시 봅니다"); loadVault();
  });
  act.appendChild(b); el.appendChild(act);
}

function vaultRow(box, title, sub, word, act) {
  const li = document.createElement("li");
  const s = document.createElement("span"); s.textContent = title;
  const i = document.createElement("small"); i.textContent = sub; s.appendChild(i);
  const b = document.createElement("button"); b.className = "rm"; b.textContent = word;
  b.onclick = () => { b.disabled = true; act().finally(() => { b.disabled = false; }); };
  li.append(s, b); box.appendChild(li);
}

function loadVault() {
  return api("/api/vault").then(v => {
    $("#c-vault").textContent = v.quarantine.length + v.allowed.length || "";
    const q = $("#quarlist"), a = $("#allowlist"); q.innerHTML = a.innerHTML = "";
    const none = box => { const li = document.createElement("li"); li.className = "muted"; li.textContent = T("비어 있습니다."); box.appendChild(li); };
    if (!v.quarantine.length) none(q);
    if (!v.allowed.length) none(a);
    v.quarantine.forEach(x => vaultRow(q, x.name, `${x.at} · ${x.path}`, T("되돌리기"), () => {
      if (!confirm(TF("{name} 을(를) 원래 자리로 되돌립니다.\n다시 쓰이게 됩니다. 계속할까요?", { name: x.name }))) return Promise.resolve();
      return api("/api/restore", { method: "POST", body: JSON.stringify({ id: x.id }) }).then(r => {
        $("#vaultmsg").textContent = r.restored ? TF("되돌렸습니다 — {path}", { path: r.restored }) : (r.error || "");
        return loadVault();
      });
    }));
    v.allowed.forEach(x => vaultRow(a, x.name, `${x.at} · ${label(x.was)} · ${x.path}`, T("허용 해제"), () =>
      api("/api/disallow", { method: "POST", body: JSON.stringify({ path: x.path }) }).then(() => {
        $("#vaultmsg").textContent = T("해제함 — 다음 검사부터 다시 봅니다"); return loadVault();
      })));
  }).catch(() => {});
}

$("#btn-quar").onclick = () => { $("#vaultmsg").textContent = ""; loadVault().then(() => { markNav("#btn-quar"); show("vault"); }); };
loadVault();


/* ── 폴더·파일 직접 검사 ─────────────────────────────────────
   웹 화면의 파일 선택은 보안 때문에 실제 경로를 주지 않는다.
   그래서 같은 PC에서 도는 서버에 부탁해 운영체제 대화상자를 띄운다. */
function markNav(sel) {
  document.querySelectorAll("nav .nav").forEach(b => b.classList.remove("on"));
  const el = document.querySelector(sel);
  if (el) el.classList.add("on");
}

function pickPath(kind) {
  const btn = $(kind === "dir" ? "#nav-dir" : "#nav-file");
  btn.disabled = true;
  api("/api/pick", { method: "POST", body: JSON.stringify({ kind }) })
    .then(r => {
      if (!r.path) return;                       // 취소한 것이다 — 아무 일도 하지 않는다
      pickedPath = r.path; pickedKind = kind; picked = null;
      markNav(kind === "dir" ? "#nav-dir" : "#nav-file");
      const word = kind === "dir" ? "폴더" : "파일";
      $("#empty-title").textContent = TF("{name} 검사", { name: word });
      $("#btn-scan-label").textContent = TF("{name} 검사", { name: T("이 ") + word });
      $("#sub-count").textContent = "";
      $("#empty-sub").lastChild.textContent = r.path;
      $("#btn-scan-quick").classList.add("hide");
      show("empty");
    })
    .catch(() => {})
    .finally(() => { btn.disabled = false; });
}

$("#nav-dir").onclick = () => pickPath("dir");
$("#nav-file").onclick = () => pickPath("file");

/* ── 설정 ──────────────────────────────────────────────── */
let roots = [];

function drawRoots() {
  const ul = $("#roots");
  ul.innerHTML = "";
  if (!roots.length) {
    const li = document.createElement("li");
    li.className = "muted"; li.textContent = T("등록된 폴더가 없습니다.");
    ul.appendChild(li); return;
  }
  roots.forEach((r, i) => {
    const li = document.createElement("li");
    const sp = document.createElement("span"); sp.textContent = r;
    const x = document.createElement("button");
    x.className = "rm"; x.textContent = T("삭제"); x.title = r;
    x.onclick = () => { roots.splice(i, 1); saveSettings(); };
    li.appendChild(sp); li.appendChild(x); ul.appendChild(li);
  });
}

function saveSettings() {
  const lg = document.querySelector('input[name="lang"]:checked');
  api("/api/settings", {
    method: "POST",
    body: JSON.stringify({ roots, lang: lg ? lg.value : undefined }),
  }).then(r => {
    roots = r.roots || [];
    drawRoots();
    const n = $("#setsaved");
    n.textContent = T("저장했습니다.");
    clearTimeout(saveSettings._t);
    saveSettings._t = setTimeout(() => { n.textContent = ""; }, 2200);
  }).catch(() => { $("#setsaved").textContent = T("저장하지 못했습니다."); });
}

$("#btn-settings").onclick = () => {
  api("/api/state").then(s => {
    roots = s.roots || [];
    drawRoots();
    const r = document.querySelector(`input[name="lang"][value="${s.lang}"]`);
    if (r) r.checked = true;
    $("#setsaved").textContent = "";
    markNav("#btn-settings");
    show("settings");
  });
};

$("#btn-root-add").onclick = () => {
  const b = $("#btn-root-add"); b.disabled = true;
  api("/api/pick", { method: "POST", body: JSON.stringify({ kind: "dir" }) })
    .then(r => { if (r.path) { roots.push(r.path); saveSettings(); } })
    .catch(() => {})
    .finally(() => { b.disabled = false; });
};

document.querySelectorAll('input[name="lang"]').forEach(
  el => el.addEventListener("change", saveSettings));


/* ── 업데이트 알림 ───────────────────────────────────────────
   트레이 풍선은 한 번 뜨고 사라진다. 자리를 비웠다 돌아온 사람도
   볼 수 있어야 하므로, 창 안에도 남겨 둔다. */
function showUpdate(u) {
  const has = !!(u && u.newer && u.latest);
  $("#v-badge").classList.toggle("hide", !has);
  const bar = $("#updbar");
  if (!has || sessionStorage.getItem("sg-upd-closed") === u.latest) {
    bar.classList.add("hide");
  } else {
    $("#upd-text").textContent = TF("새 버전 {ver} 이(가) 있습니다. 지금 폴더를 통째로 지우고 새로 푸세요 — 덮어쓰면 변조되거나 끼어든 파일이 남을 수 있습니다.", { ver: u.latest });
    const a = $("#upd-link");
    if (u.url) { a.href = u.url; a.classList.remove("hide"); }
    else { a.classList.add("hide"); }
    bar.classList.remove("hide");
  }
  const st = $("#upd-state");
  if (st) {
    st.textContent = has
      ? (u.at ? TF("새 버전 {ver} 있음 · {at} 확인", { ver: u.latest, at: u.at })
              : TF("새 버전 {ver} 있음", { ver: u.latest }))
      : (u && u.at ? TF("최신입니다 · {at} 확인", { at: u.at })
                   : T("아직 확인한 적이 없습니다."));
  }
}

$("#upd-close").onclick = () => {
  // 이번에 띄운 창에서만 닫는다. 다시 열면 또 보인다 — 넘길 일이 아니다.
  const t = $("#upd-text").textContent.match(/새 버전 ([^\s]+)/);
  if (t) sessionStorage.setItem("sg-upd-closed", t[1]);
  $("#updbar").classList.add("hide");
};

function checkUpdate(where) {
  const btn = $("#btn-checkupd");
  if (btn) { btn.disabled = true; }
  if (where) where.textContent = T("확인 중…");
  return api("/api/checkupdate", { method: "POST", body: "{}" })
    .then(r => {
      if (!r.ok) {
        // 파이썬 오류 원문을 그대로 보여주지 않는다. 자세한 건 툴팁에만 남긴다.
        if (where) {
          where.textContent = T("확인하지 못했습니다. 사이트에 연결되지 않습니다.");
          where.title = r.error || "";
        }
        return;
      }
      const bits = [];
      if (r.feed_newer) bits.push(TF("위험 정보 {ver} 반영 ({n}건)",
                                { ver: r.feed_version, n: r.count }));
      if (r.app_newer) bits.push(TF("새 버전 {ver} 있음", { ver: r.app_latest }));
      if (where) where.textContent = bits.length ? bits.join(" · ") : T("최신입니다.");
      showUpdate({ newer: r.app_newer, latest: r.app_latest, url: r.app_url, at: "방금" });
      return api("/api/state").then(s => {
        $("#v-feed").textContent = s.feed_version
          ? `위험 정보 ${s.feed_version}${s.feed_at ? " · " + s.feed_at : ""}`
          : "위험 정보 아직 안 받음";
      });
    })
    .catch(() => { if (where) where.textContent = T("확인하지 못했습니다."); })
    .finally(() => { if (btn) btn.disabled = false; });
}

$("#btn-checkupd").onclick = () => checkUpdate($("#upd-state"));
$("#ver").onclick = () => { $("#btn-settings").click(); setTimeout(() => checkUpdate($("#upd-state")), 60); };


/* ── 실시간 감시 ─────────────────────────────────────────────
   켜 두면 파일이 새로 생기거나 바뀔 때 그때그때 검사한다.
   트레이 메뉴의 같은 기능과 상태를 공유한다. */
function showWatch(w) {
  const on = !!(w && w.on);
  const b = $("#btn-watch");
  b.classList.toggle("watching", on);
  // 켜 놓고 볼 폴더가 없으면 아무 일도 안 일어난다. 그 사실을 숨기지 않는다.
  const txt = on
    ? (w.roots ? TF("실시간 감시 켜짐 · {n}곳", { n: w.roots })
               : T("실시간 감시 켜짐 · 감시할 폴더 없음"))
    : T("실시간 감시 꺼짐");
  // 점(dot) 은 남기고 글자만 바꾼다
  const dot = b.querySelector(".dot");
  b.textContent = "";
  if (dot) b.appendChild(dot);
  b.appendChild(document.createTextNode(txt));
}

$("#btn-watch").onclick = () => {
  const b = $("#btn-watch");
  const turningOn = !b.classList.contains("watching");
  b.disabled = true;
  api("/api/watch", { method: "POST", body: JSON.stringify({ on: turningOn }) })
    .then(r => {
      showWatch(r);
      if (!r.ok && r.error) alert(T("감시를 켜지 못했습니다.\n") + r.error);
    })
    .catch(() => {})
    .finally(() => { b.disabled = false; });
};
