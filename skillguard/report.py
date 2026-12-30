# -*- coding: utf-8 -*-
"""결과 출력 — 콘솔 텍스트와 HTML 보고서.

화면에 보이는 글은 i18n.t() 를 거친다. 판정값 자체는 한국어로 두고
보여줄 때만 번역한다 — 비교에 쓰는 값이라 바꾸면 동작이 깨진다.
"""
import html
import time
from pathlib import Path
from typing import List

from .i18n import t as _, tf, lang
from .engine import Result
from .explain import STAGE_DESC, build as build_story
from .provenance import collect as collect_origin
from .rules import SEV_KO, SEV_ORDER

ICON = {"critical": "■", "high": "▲", "medium": "●", "low": "·", "info": " "}
VERDICT_COLOR = {"사용 금지": "#bf2600", "확인 후 사용": "#ff8b00",
                 "검토 권장": "#0747a6", "이상 없음": "#006644"}
TRUST_COLOR = {"known": "#006644", "partial": "#ff8b00", "unknown": "#bf2600"}


def verdict_word(v: str) -> str:
    """사람이 읽는 판정 이름. '확인 후 사용' 은 안에서 비교에 쓰는 값이다."""
    return _("위험 요소 있음" if v == "확인 후 사용" else v)


def sort_findings(res: Result):
    return sorted(res.findings, key=lambda f: (SEV_ORDER.index(f.sev), f.where, f.line))


# ───────────────────────── 텍스트 ─────────────────────────

def to_text(res: Result, verbose: bool = True) -> str:
    c = res.counts()
    out = [f"{res.target}",
           tf("  구분 {o} · 종류 {k} · 판정 {v} · 위험도 {s}", o=_(res.origin_label),
              k=_(res.kind), v=verdict_word(res.verdict), s=res.score),
           tf("  검사한 파일 {n}개 · 제외한 이미지/폰트 {a}개", n=res.files_scanned, a=res.assets_skipped),
           tf("  치명 {cr} · 높음 {h} · 중간 {m} · 낮음 {l}", cr=c["critical"], h=c["high"],
              m=c["medium"], l=c["low"])]

    # 제작자
    out.append("")
    out.append("  [" + _("제작자·출처") + "]")
    for o in collect_origin(res.target, res.kind):
        out.append(tf("    {name}  —  신뢰 {trust}",
                      name=o.label or _("(이름 없음)"), trust=_(o.trust_ko)))
        out.append(tf("      제작자  {who}", who=o.who or _("불명")))
        if o.version:
            out.append(tf("      버전    {v}", v=o.version))
        if o.source:
            out.append(tf("      출처    {v}", v=o.source))
        if o.repo or o.homepage:
            out.append(tf("      주소    {v}", v=o.repo or o.homepage))
        if o.evidence:
            out.append(tf("      근거    {v}", v=o.evidence))
        for n in o.notes:
            out.append(f"      · {_(n)}")

    if res.findings:
        st = build_story(res)
        if st.entries:
            out.append("")
            out.append("  [" + _("언제 돌아가나") + "]")
            for e in st.entries:
                out.append(f"    · {e.when}")
                out.append(f"      → {e.what}   [{e.where}]")
        if st.ordered:
            out.append("")
            out.append("  [" + _("그 흐름 속에서 무엇을 하나") + "]")
            for stage, fs in st.ordered:
                out.append(f"    {_(stage)} ({len(fs)}) — {_(STAGE_DESC[stage])}")
                for f in fs:
                    loc = f"{f.where}:{f.line}" if f.line else f.where
                    out.append(f"      - {_(f.msg)}  ({loc})")
        if st.chain:
            out.append("")
            out.append("  [" + _("그래서 무슨 일이 생기나") + "]")
            for ch in st.chain:
                out.append(f"    · {_(ch).replace('**', '')}")

    if verbose and res.findings:
        out.append("")
        out.append(tf("  [탐지 상세]  확인 필요 {s}건 · 참고(증거 약함) {w}건",
                      s=len(res.strong), w=len(res.weak)))
        for f in sort_findings(res):
            if f.confidence != "high":
                continue
            out.append(f"  {ICON[f.sev]} [{_(SEV_KO[f.sev])}] {f.rule_id}  {_(f.msg)}")
            loc = f"{f.where}:{f.line}" if f.line else f.where
            out.append(f"      {_('위치')} {loc}")
            if f.context:
                for ln in f.context.splitlines():
                    out.append(f"      {ln}")
            elif f.excerpt:
                out.append(f"      {_('내용')} {f.excerpt}")
            out.append(f"      {_('조치')} {_(f.advice)}")
            if f.ref:
                out.append(f"      {_('근거')} {f.ref}")
        for f in sort_findings(res):
            if f.confidence == "high":
                continue
            loc = f"{f.where}:{f.line}" if f.line else f.where
            out.append(f"    · [{_('참고')}] {f.rule_id} {_(f.msg)}  ({loc})")
            if f.why_low:
                out.append(tf("      증거 약함 — {why}", why=_(f.why_low)))

    if res.notes:
        out.append("")
        out.append("  [" + _("참고") + "]")
        for n in res.notes:
            out.append(f"    · {_(n)}")

    if res.gaps:
        out.append("")
        out.append("  [" + _("검사하지 못한 항목") + "]")
        for why, n in res.gaps.items():
            out.append(f"    {_(why)} ({n})")
    return "\n".join(out)


# ───────────────────────── HTML ─────────────────────────

def _origin_html(res: Result) -> str:
    rows = []
    for o in collect_origin(res.target, res.kind):
        color = TRUST_COLOR[o.trust]
        link = o.repo or o.homepage
        link_html = (f"<a href='{html.escape(link)}' target='_blank' rel='noopener'>"
                     f"{html.escape(link)}</a>") if link.startswith(("http://", "https://")) \
            else html.escape(link or "—")
        notes = "".join(f"<li>{html.escape(_(n))}</li>" for n in o.notes)
        rows.append(f"""
<div class='orig'>
  <div class='orig-head'>
    <span class='orig-name'>{html.escape(o.label or _('(이름 없음)'))}</span>
    <span class='badge' style='background:{color}'>{tf("제작자 {trust}", trust=_(o.trust_ko))}</span>
  </div>
  <table class='kv'>
    <tr><th>{_("제작자")}</th><td>{html.escape(o.who) if o.who else "<em class='miss'>" + _("적혀 있지 않음") + "</em>"}</td></tr>
    <tr><th>{_("버전")}</th><td>{html.escape(o.version) or '—'}</td></tr>
    <tr><th>{_("출처")}</th><td>{html.escape(o.source) or '—'}</td></tr>
    <tr><th>{_("주소")}</th><td>{link_html}</td></tr>
    <tr><th>{_("확인 근거")}</th><td>{html.escape(o.evidence) or '—'}</td></tr>
  </table>
  {f"<ul class='notes'>{notes}</ul>" if notes else ""}
</div>""")
    return "".join(rows)


def _story_html(res: Result) -> str:
    if not res.findings:
        return ""
    st = build_story(res)
    parts = []

    if st.entries:
        items = "".join(
            f"<li><div class='when'>{html.escape(e.when)}</div>"
            f"<div class='what'>{html.escape(e.what)}"
            f"<span class='fileref'>{html.escape(e.where)}</span></div></li>"
            for e in st.entries)
        parts.append(f"<h3>{_('언제 돌아가나')}</h3><ul class='entries'>{items}</ul>")

    if st.ordered:
        blocks = []
        for stage, fs in st.ordered:
            lis = "".join(
                f"<li><b>{html.escape(_(f.msg))}</b>"
                f"<span class='fileref'>{html.escape(f.where)}"
                f"{':' + str(f.line) if f.line else ''}</span></li>" for f in fs)
            blocks.append(
                f"<div class='stage'><div class='stage-h'><span class='stage-n'>{_(stage)}</span>"
                f"<span class='stage-d'>{html.escape(_(STAGE_DESC[stage]))}</span></div>"
                f"<ul>{lis}</ul></div>")
        parts.append(f"<h3>{_('그 흐름 속에서 무엇을 하나')}</h3>"
                     f"<div class='stages'>{''.join(blocks)}</div>")

    if st.chain:
        lis = "".join("<li>" + html.escape(_(c)).replace("**", "") + "</li>" for c in st.chain)
        parts.append(f"<h3>{_('그래서 무슨 일이 생기나')}</h3><ul class='chain'>{lis}</ul>")

    return f"<div class='story'>{''.join(parts)}</div>" if parts else ""


ORIGIN_COLOR = {"user": "#0747a6", "vendor": "#6b778c", "mixed": "#6b778c"}
RISKY = {"사용 금지", "확인 후 사용"}


def _summary_html(results: List[Result]) -> str:
    groups = {"user": [], "vendor": [], "mixed": []}
    for r in results:
        groups.setdefault(r.origin_tag, []).append(r)
    cards = []
    for tag, title, hint in (
            ("user", "직접 추가한 것", "실제로 고를 수 있는 부분입니다. 여기를 먼저 보세요."),
            ("mixed", "앱 설정 파일", "파일은 앱이 쓰지만, 안의 MCP 서버는 직접 넣은 것입니다."),
            ("vendor", "제조사 기본", "도구를 깔면 딸려오는 것입니다.")):
        g = groups.get(tag) or []
        if not g:
            continue
        risky = [x for x in g if x.verdict in RISKY]
        cards.append(
            f"<div class='sumcard'><div class='sumtitle'>{_(title)}</div>"
            f"<div class='sumnum'>{len(g)}<span class='sumunit'>{'개' if lang() == 'ko' else ''}</span></div>"
            f"<div class='sumrisk {'hot' if risky else ''}'>"
            f"{tf('확인 필요 {n}건', n=len(risky)) if risky else _('이상 없음')}</div>"
            f"<div class='sumhint'>{_(hint)}</div></div>")
    return (f"<section class='summary'><h3>{_('한눈에')}</h3><div class='sumgrid'>{''.join(cards)}</div>"
            "<p class='warn'>" + _("제조사 기본이라고 안전한 것은 아닙니다. ")
            + _("2026년 10월 Cursor 사건은 진짜 퍼블리셔 이름을 단 변조판이었습니다. ")
            + _("그래서 이 구분은 판정을 낮추는 데 쓰지 않고, 어디를 먼저 볼지 정하는 데만 씁니다.") + "</p>"
            "</section>") if cards else ""


def _findings_html(fs, weak=False) -> str:
    out = []
    for f in fs:
        loc = html.escape(f"{f.where}:{f.line}" if f.line else f.where)
        short = loc if len(loc) < 64 else "…" + loc[-61:]
        ev = ""
        if f.context or f.excerpt:
            inner = (f"<pre class='ctx'>{html.escape(f.context)}</pre>" if f.context
                     else f"<pre class='ctx'>{html.escape(f.excerpt)}</pre>")
            ev = (f"<details class='eved'><summary>{_('원문 보기')}</summary>"
                  f"<div class='evloc'>{loc}</div>{inner}</details>")
        low = (f"<span class='lowwhy'>{html.escape(_(f.why_low))}</span>"
               if weak and f.why_low else "")
        out.append(
            f"<li class='fi'>"
            f"<span class='sev s-{f.sev}'>{_(SEV_KO[f.sev])}</span>"
            f"<span class='rid'>{html.escape(f.rule_id)}</span>"
            f"<div class='fbody'>"
            f"<div class='msg'>{html.escape(_(f.msg))}{low}</div>"
            f"<div class='loc' title='{loc}'>{short}</div>"
            f"<div class='adv'>{html.escape(_(f.advice))}</div>"
            + (f"<div class='ref'>{html.escape(f.ref)}</div>" if f.ref else "")
            + ev + "</div></li>")
    return f"<ul class='flist'>{''.join(out)}</ul>"


def to_html(results: List[Result], out: Path) -> Path:
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    results = sorted(results, key=lambda r: (
        {"user": 0, "mixed": 1, "vendor": 2}.get(r.origin_tag, 3), -r.score))
    sections = []
    for res in results:
        color = VERDICT_COLOR.get(res.verdict, "#172b4d")
        clean = res.verdict == "이상 없음"
        strong = sorted(res.strong, key=lambda f: (SEV_ORDER.index(f.sev), f.where, f.line))
        weak = sorted(res.weak, key=lambda f: (SEV_ORDER.index(f.sev), f.where, f.line))

        inner = []
        if res.notes:
            nl = "".join(f"<li>{html.escape(_(n))}</li>" for n in res.notes)
            inner.append(f"<ul class='infonotes'>{nl}</ul>")
        inner.append(f"<h3>{_('제작자·출처')}</h3>" + _origin_html(res))
        st = _story_html(res)
        if st:
            inner.append(st)
        if strong:
            inner.append(f"<h3>{_('확인이 필요한 신호')} <span class='n'>{len(strong)}</span></h3>"
                         + _findings_html(strong))
        if weak:
            inner.append(
                f"<h3>{_('참고 — 증거가 약한 신호')} <span class='n'>{len(weak)}</span></h3>"
                "<p class='weaknote'>" + _("번들(압축) 코드에서 나왔거나 이 도구의 본래 기능에 해당합니다. ")
                + _("판정에 1/5 만 반영했습니다.") + "</p>" + _findings_html(weak, weak=True))
        if not strong and not weak:
            inner.append(f"<p class='none'>{_('규칙에 걸린 항목이 없습니다.')}</p>")
        if res.gaps:
            gl = "".join(f"<li>{html.escape(_(w))} ({n})</li>" for w, n in res.gaps.items())
            inner.append(f"<h3>{_('검사하지 못한 항목')}</h3><ul class='gaps'>{gl}</ul>")

        path = html.escape(str(res.target))
        shown = path if len(path) < 92 else "…" + path[-89:]
        counts = (f"<span class='c hot'>{tf('확인 필요 {n}', n=len(strong))}</span>" if strong else
                  f"<span class='c ok'>{tf('확인 필요 {n}', n=0)}</span>")
        if weak:
            counts += f"<span class='c dim'>{tf('참고 {n}', n=len(weak))}</span>"
        sections.append(f"""
<details class='tgt'{"" if clean else " open"}>
  <summary>
    <span class='verd' style='color:{color}'>{verdict_word(res.verdict)}</span>
    <span class='tpath' title='{path}'>{shown}</span>
    <span class='obadge' style='background:{ORIGIN_COLOR.get(res.origin_tag, "#6b778c")}'>{html.escape(_(res.origin_label))}</span>
    {counts}
  </summary>
  <div class='tbody'>{''.join(inner)}</div>
</details>""")

    doc = f"""<!DOCTYPE html><html lang="{lang()}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{_('SkillGuard 검사 보고서')}</title><style>
*{{box-sizing:border-box}}
body{{font-family:'Malgun Gothic','Segoe UI',system-ui,sans-serif;margin:0;background:#f4f5f7;
  color:#172b4d;line-height:1.5;font-size:14px}}
header{{background:#172b4d;color:#fff;padding:18px 26px}}
header h1{{margin:0;font-size:18px}} header p{{margin:5px 0 0;opacity:.75;font-size:12.5px}}
main{{max-width:1180px;margin:0 auto;padding:18px}}
h3{{font-size:12.5px;margin:18px 0 7px;color:#5e6c84;font-weight:700;letter-spacing:.02em}}
h3 .n{{background:#dfe1e6;color:#42526e;border-radius:9px;padding:0 7px;font-size:11px;margin-left:5px}}

/* 대상 카드 — 접었다 폈다 */
details.tgt{{background:#fff;border-radius:6px;margin-bottom:9px;box-shadow:0 1px 2px rgba(9,30,66,.14);overflow:hidden}}
details.tgt>summary{{list-style:none;cursor:pointer;padding:12px 16px;display:flex;align-items:center;
  gap:10px;flex-wrap:wrap;user-select:none}}
details.tgt>summary::-webkit-details-marker{{display:none}}
details.tgt>summary:hover{{background:#f7f8fa}}
details.tgt>summary::before{{content:"▸";color:#8993a4;font-size:12px;flex:none}}
details.tgt[open]>summary::before{{content:"▾"}}
details.tgt[open]>summary{{border-bottom:1px solid #ebecf0}}
.verd{{font-weight:700;font-size:15px;flex:none;min-width:74px}}
.tpath{{flex:1;min-width:200px;font-size:12px;color:#5e6c84;font-family:Consolas,monospace;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap;direction:rtl;text-align:left}}
.obadge{{color:#fff;font-size:10.5px;font-weight:700;padding:2px 8px;border-radius:9px;flex:none}}
.c{{font-size:11.5px;font-weight:700;padding:2px 8px;border-radius:9px;flex:none}}
.c.hot{{background:#ffebe6;color:#bf2600}} .c.ok{{background:#e3fcef;color:#006644}}
.c.dim{{background:#f4f5f7;color:#6b778c}}
.tbody{{padding:4px 18px 16px}}

/* 탐지 목록 — 한 줄에 요점, 원문은 접어 둠 */
ul.flist{{list-style:none;margin:0;padding:0}}
li.fi{{display:flex;gap:9px;padding:9px 0;border-top:1px solid #f0f1f3;align-items:flex-start}}
li.fi:first-child{{border-top:none}}
.sev{{flex:none;width:36px;text-align:center;font-weight:700;font-size:11px;padding:2px 0;border-radius:3px}}
.s-critical{{background:#ffebe6;color:#bf2600}} .s-high{{background:#fffae6;color:#974f0c}}
.s-medium{{background:#deebff;color:#0747a6}} .s-low{{background:#f4f5f7;color:#6b778c}}
.rid{{flex:none;width:52px;color:#8993a4;font-family:Consolas,monospace;font-size:11px;padding-top:2px}}
.fbody{{flex:1;min-width:0}}
.msg{{font-weight:600;font-size:13px}}
.loc{{color:#8993a4;font-size:11.5px;font-family:Consolas,monospace;margin-top:1px;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}}
.adv{{color:#006644;font-size:12px;margin-top:3px}}
.ref{{color:#8993a4;font-size:11px}}
.lowwhy{{margin-left:7px;font-size:11px;font-weight:400;color:#974f0c;background:#fffae6;
  padding:1px 6px;border-radius:3px}}
details.eved{{margin-top:5px}}
details.eved>summary{{cursor:pointer;font-size:11.5px;color:#0747a6;list-style:none;display:inline-block;
  padding:1px 8px;border:1px solid #dfe1e6;border-radius:3px}}
details.eved>summary::-webkit-details-marker{{display:none}}
details.eved>summary:hover{{background:#f4f5f7}}
.evloc{{font-family:Consolas,monospace;font-size:11px;color:#6b778c;margin:6px 0 3px;word-break:break-all}}
pre.ctx{{background:#172b4d;color:#dfe6f5;border-radius:4px;padding:9px 11px;margin:0;
  font-family:Consolas,'D2Coding',monospace;font-size:11px;line-height:1.55;
  max-height:230px;overflow:auto;white-space:pre}}

/* 제작자 */
.orig{{border:1px solid #ebecf0;border-radius:5px;padding:10px 13px;margin-bottom:7px;background:#fafbfc}}
.orig-head{{display:flex;align-items:center;gap:9px;margin-bottom:6px;flex-wrap:wrap}}
.orig-name{{font-weight:700;font-size:13px}}
.badge{{color:#fff;font-size:10.5px;font-weight:700;padding:2px 8px;border-radius:9px}}
table.kv{{width:100%;border-collapse:collapse;font-size:12.5px}}
table.kv th{{text-align:left;width:84px;color:#6b778c;font-weight:400;padding:2px 0;vertical-align:top}}
table.kv td{{padding:2px 0;word-break:break-all}}
.miss{{color:#bf2600;font-style:normal}}
.notes{{margin:6px 0 0;padding-left:16px;font-size:11.5px;color:#8c6b00}}

/* 동작 흐름 */
.story{{background:#f7f8fa;border-left:3px solid #4c9aff;border-radius:0 5px 5px 0;
  padding:2px 14px 12px;margin-top:14px}}
.story h3{{margin:14px 0 7px}}
ul.entries{{list-style:none;margin:0;padding:0}}
ul.entries li{{padding:6px 0;border-bottom:1px dashed #dfe1e6}}
ul.entries li:last-child{{border:none}}
.when{{font-weight:600;font-size:12.5px}}
.what{{font-size:12px;color:#44546f;margin-top:1px}}
.fileref{{display:inline-block;margin-left:6px;font-family:Consolas,monospace;font-size:10.5px;
  background:#dfe1e6;color:#42526e;padding:1px 6px;border-radius:3px}}
.stages{{display:flex;flex-direction:column;gap:6px}}
.stage{{background:#fff;border:1px solid #e3e6ea;border-radius:4px;padding:8px 11px}}
.stage-h{{display:flex;align-items:baseline;gap:8px;flex-wrap:wrap}}
.stage-n{{font-weight:700;font-size:12px;background:#dfe6f5;padding:1px 8px;border-radius:3px}}
.stage-d{{font-size:11px;color:#6b778c}}
.stage ul{{margin:6px 0 0;padding-left:16px;font-size:12px}}
ul.chain{{margin:0;padding-left:16px;font-size:12.5px}}
ul.chain li{{margin:5px 0;font-weight:500}}

/* 요약 */
.summary{{background:#fff;border-radius:6px;padding:14px 18px;margin-bottom:12px;
  box-shadow:0 1px 2px rgba(9,30,66,.14)}}
.sumgrid{{display:flex;gap:10px;flex-wrap:wrap}}
.sumcard{{flex:1;min-width:180px;border:1px solid #ebecf0;border-radius:5px;padding:11px 13px}}
.sumtitle{{font-size:11.5px;color:#6b778c;font-weight:700}}
.sumnum{{font-size:25px;font-weight:700;line-height:1.2}}
.sumunit{{font-size:12px;font-weight:400;color:#6b778c;margin-left:3px}}
.sumrisk{{font-size:12px;font-weight:700;color:#006644}}
.sumrisk.hot{{color:#bf2600}}
.sumhint{{font-size:11px;color:#6b778c;margin-top:4px;line-height:1.4}}
.warn{{margin:12px 0 0;padding:9px 13px;background:#fffae6;border-left:3px solid #ffc400;
  border-radius:0 4px 4px 0;font-size:12px;color:#5c4200}}
.weaknote{{font-size:11.5px;color:#6b778c;margin:0 0 6px}}
.infonotes{{margin:10px 0 0;padding:8px 13px 8px 28px;background:#e9f2ff;border-left:3px solid #4c9aff;
  border-radius:0 4px 4px 0;font-size:12px;color:#44546f}}
.gaps{{font-size:11.5px;color:#8c6b00;padding-left:16px}}
.none{{color:#006644;font-weight:600;margin:6px 0}}
.bar{{display:flex;gap:8px;align-items:center;margin-bottom:10px;font-size:12px;color:#5e6c84}}
.bar button{{font:inherit;cursor:pointer;background:#fff;border:1px solid #dfe1e6;border-radius:4px;
  padding:4px 11px;color:#42526e}}
.bar button:hover{{background:#f4f5f7}}
footer{{max-width:1180px;margin:0 auto;padding:0 18px 30px;color:#6b778c;font-size:11.5px;line-height:1.7}}
</style></head><body>
<header><h1>{_('SkillGuard 검사 보고서')}</h1><p>{stamp} · {tf('대상 {n}개', n=len(results))}</p></header>
<main>
{_summary_html(results)}
<div class='bar'>
  <button onclick="document.querySelectorAll('details.tgt').forEach(d=>d.open=true)">{_('모두 펼치기')}</button>
  <button onclick="document.querySelectorAll('details.tgt').forEach(d=>d.open=false)">{_('모두 접기')}</button>
  <button onclick="document.querySelectorAll('details.eved').forEach(d=>d.open=true)">{_('원문 모두 보기')}</button>
  <span>{_('제목을 누르면 열리고 닫힙니다')}</span>
</div>
{''.join(sections)}
</main>
<footer>
{_('정적 검사 결과입니다. 검사 대상 코드를 실행하지 않았고, 검사한 파일을 외부로 보내지 않았습니다.')}<br>
{_('<b>제작자 정보</b>는 대상이 스스로 적어 둔 값을 읽은 것입니다. 서명으로 검증한 것이 아니므로 누구나 꾸며 쓸 수 있습니다.')}<br>
{_('<b>동작 설명</b>은 파일에 적힌 내용으로 재구성한 것입니다. 실제로 실행해 본 결과가 아닙니다.')}<br>
{_('탐지가 없다고 안전이 보증되지는 않습니다. 원격 서버의 동작, 외부 의존성 내용, 바이너리 내부는 검사 범위 밖입니다.')}
</footer></body></html>"""
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(doc, "utf-8")
    return out
