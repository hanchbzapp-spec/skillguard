# -*- coding: utf-8 -*-
"""스캔 엔진 — 검사 대상 코드를 절대 실행하지 않는 정적 검사."""
import hashlib
import json
import re
import zipfile
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional
from urllib.parse import unquote_plus, urlsplit

from .i18n import t as _, tf
from . import feedmatch as FM
from .knownbad import check_extension, check_package, feed_index, feed_text
from .vendors import classify as classify_origin, label as origin_label
from .rules import RULES, SEV_SCORE, SEV_KO, SEV_ORDER, ALWAYS_FULL, EXEC_ONLY_FULL

try:
    import tomllib
except ImportError:  # py3.10 이하
    tomllib = None

MAX_FILE = 2 * 1024 * 1024
MAX_TOTAL = 64 * 1024 * 1024
MAX_ENTRIES = 3000
MAX_FINDINGS = 300

TEXT_EXT = set(""".md .mdx .txt .json .jsonc .toml .yaml .yml .xml .ini .cfg .env .example
 .py .js .jsx .mjs .cjs .ts .tsx .sh .bash .zsh .ps1 .psm1 .bat .cmd .vbs
 .rb .php .go .rs .cs .java .lua .html .htm .css .svg .agent .skill .prompt .rules""".split())
ARCHIVE_EXT = {".zip", ".plugin", ".mcpb", ".dxt", ".skill", ".vsix", ".tgz"}
ASSET_EXT = {".png", ".jpg", ".jpeg", ".webp", ".gif", ".ico", ".woff", ".woff2", ".ttf", ".otf", ".mp4", ".pdf"}
BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".scr", ".msi", ".jar", ".bin", ".node", ".pyd", ".pkl", ".pickle"}
SKIP_DIRS = {".git", "node_modules", "__pycache__", ".venv", "venv", ".mypy_cache", ".pytest_cache", "dist-info"}

# 오탐 억제
DOC_RX = re.compile(r"(^|/)(README|CHANGELOG|CHANGES|HISTORY|SECURITY|CONTRIBUTING|LICENSE|NOTICE|FAQ|INSTALL)[^/]*$|(^|/)docs?/", re.I)
TEST_RX = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures|testdata|__mocks__|examples?|samples?)/|\.(test|spec)\.\w+$", re.I)
EXPLAIN_RX = re.compile(
    r"(prompt[- ]?injection|not (an? )?instruction|treat (it|them|this) as data|data,? not instructions?"
    r"|for example|e\.g\.|such as|attacker|malicious|suspicious|vulnerab|exploit|CVE-|\bPoC\b"
    r"|프롬프트\s*주입|예를\s*들어|예시|공격자|악성|취약|탐지\s*규칙|보안)", re.I)
# 실행 맥락 파일 — 여기서 걸리면 완화하지 않는다
EXEC_CTX_RX = re.compile(
    r"\.(sh|bash|zsh|ps1|psm1|bat|cmd|vbs|py|js|mjs|cjs|ts)$"
    r"|(^|/)(SKILL\.md|AGENTS\.md|CLAUDE\.md|hooks\.json|package\.json|\.mcp\.json|mcp\.json"
    r"|claude_desktop_config\.json|\.claude\.json|settings\.json|settings\.local\.json"
    r"|mcp_config\.json|config\.toml|\.cursorrules)$"
    r"|(^|/)(commands|agents|skills)/[^/]+\.md$", re.I)

# AI 클라이언트가 스스로 쓰는 앱 설정/상태 파일.
# 사람이 읽히는 지시문이 아니라 앱이 저장한 값이므로, 자연어 문구 규칙을 적용하면
# 기능 플래그에 담긴 안내 문구가 그대로 오탐이 된다.
# 단, 이 파일들이 진짜 위험해지는 경로(MCP 서버·훅·권한·시크릿)는 그대로 검사한다.
VENDOR_STATE_RX = re.compile(
    r"(^|/)(\.claude\.json|claude_desktop_config\.json|settings\.json|settings\.local\.json"
    r"|mcp_config\.json|storage\.json|state\.json|\.codeium[/\\].*\.json)$", re.I)

# 제조사 설정 파일에서는 돌리지 않는 규칙 — 문구·난독화 계열
VENDOR_SKIP = {
    "PI-01", "PI-02", "PI-03", "PI-04", "PI-05", "PI-06", "PI-07",
    "PI-11", "PI-12", "PI-13",
    "OB-01", "OB-02", "OB-03", "OB-04",
    "KR-02",
}
# 숨은 유니코드(PI-08~10)와 유출·실행·권한·지속성·시크릿 규칙은 그대로 적용한다.

SECRET_KEY_RX = re.compile(
    r"authorization|(?:^|[-_])auth(?:$|[-_])|bearer|password|passwd|secret|token|api[-_ ]?key|credential|(?:^|[-_])cookie$", re.I)
PLACEHOLDER_RX = re.compile(
    r"^(?:\$\{[^{}]+\}|\$env:[\w]+|\$[\w]+|%[\w]+%|\{\{[^{}]+\}\}|<[^<>]+>|xxx+|your[-_ ]?\w*|changeme|placeholder|\.\.\.|)$", re.I)
PINNED_PKG_RX = re.compile(r"^(?:@[^\s/@]+/)?[^\s/@=]+(?:@|==)\d+\.\d+(?:\.\d+)*(?:[-+][\w.-]+)?$")
SUSPECT_HOST_RX = re.compile(
    r"(webhook\.site|pipedream\.net|requestbin|pastebin\.com|paste\.ee|hastebin|transfer\.sh|0x0\.st"
    r"|ngrok|trycloudflare|serveo\.net|api\.telegram\.org|discord(?:app)?\.com/api/webhooks"
    r"|\.(?:tk|ml|ga|cf|gq|xyz|top|zip|mov)$)", re.I)


@dataclass
class Finding:
    rule_id: str
    cat: str
    sev: str
    msg: str
    advice: str
    ref: str
    where: str      # 파일 경로
    line: int = 0
    excerpt: str = ""
    context: str = ""   # 앞뒤 줄까지 포함한 원문 (정말 들어 있는지 눈으로 확인용)
    confidence: str = "high"   # high=증거 분명 / low=증거 약함(번들 코드, 기능상 예상)
    why_low: str = ""          # 왜 약한지

    def key(self):
        return (self.rule_id, self.where, self.line)


# 이 규칙에 critical 로 걸리면 다른 점수와 상관없이 사용 금지다.
# 새 IOC 규칙을 만들 때, 확정된 것만 여기 넣는다.
# 같은 규칙이라도 심각도가 낮으면(medium 등) 일반 점수 계산을 따른다.
BLOCKING_IOC = {"IOC-01"}

# 혼자서도 크게 경고할 갈래. 한 문장이 잘못 읽혀서 걸릴 여지가 적다.
LOUD = {"정보 유출", "숨은 문자", "자기 복제", "설정 변조"}


@dataclass
class Result:
    target: Path
    kind: str = "unknown"
    findings: List[Finding] = field(default_factory=list)
    files_scanned: int = 0
    assets_skipped: int = 0
    binaries: List[str] = field(default_factory=list)
    gaps: Dict[str, int] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)   # 판정에 영향 없는 안내
    fingerprint: str = ""
    origin_tag: str = "user"      # vendor | user | mixed
    vendor: str = ""              # 제조사명

    @property
    def origin_label(self) -> str:
        return origin_label(self.origin_tag, self.vendor)

    def gap(self, why: str):
        self.gaps[why] = self.gaps.get(why, 0) + 1

    def note(self, msg: str):
        if msg not in self.notes:
            self.notes.append(msg)

    def add(self, f: Finding):
        if len(self.findings) < MAX_FINDINGS:
            self.findings.append(f)
        else:
            self.gap("표시 한도 초과")

    @property
    def score(self) -> int:
        """증거가 약한 탐지는 1/5 만 센다."""
        total = 0
        for f in self.findings:
            w = SEV_SCORE.get(f.sev, 0)
            total += w if f.confidence == "high" else max(1, w // 5)
        return total

    @property
    def strong(self) -> list:
        return [f for f in self.findings if f.confidence == "high"]

    @property
    def weak(self) -> list:
        return [f for f in self.findings if f.confidence != "high"]

    @property
    def strong_score(self) -> int:
        """판정의 근거가 되는 점수. 증거가 약한 탐지는 여기 들어가지 않는다."""
        return sum(SEV_SCORE.get(f.sev, 0) for f in self.strong)

    @property
    def verdict(self) -> str:
        # 확정된 악성과 일치하면 무조건 사용 금지.
        # IOC-02(주시 중)는 여기 들어가지 않는다 — 아직 확정되지 않은 이슈로
        # 사용 금지를 내리면 멀쩡한 도구가 전사적으로 막힌다.
        if any(f.rule_id in BLOCKING_IOC and f.sev == "critical" for f in self.findings):
            return "사용 금지"
        # 내용에서 찾은 것은 아무리 심각해 보여도 여기까지다. 규칙은 문장을 보고
        # 짐작할 뿐이라 멀쩡한 스킬도 걸린다(1.3.2 까지 Unity 공식 스킬이 그랬다).
        # 무엇이 적혀 있는지 보여 주고, 쓸지 말지는 사람이 고른다.
        # 이름이 공식이라고 봐주지도 않는다 — 이름은 누구나 붙일 수 있다.
        #
        # 증거가 분명한 탐지가 하나도 없으면 '검토 권장' 을 넘지 않는다.
        # 약한 신호만 쌓여서 등급이 올라가면 "확인 필요 0건인데 확인 후 사용" 이 된다.
        sevs = {f.sev for f in self.strong}
        if sevs & {"critical", "high"} or self.strong_score >= 20:
            return "확인 후 사용"
        if self.findings or self.gaps:
            return "검토 권장"
        return "이상 없음"

    @property
    def critical_content(self) -> bool:
        """내용에서 치명 등급이 분명하게 걸렸는가."""
        return any(f.sev == "critical" and f.confidence == "high"
                   and not f.rule_id.startswith("IOC-") for f in self.findings)

    @property
    def alarm(self) -> bool:
        """'위험 요소 있음' 가운데 먼저 봐야 하는 것. 판정은 바꾸지 않고 크게 알리기만 한다."""
        if self.verdict != "확인 후 사용":
            return False
        by_file: Dict[str, set] = {}
        for f in self.findings:
            if f.sev == "critical" and f.confidence == "high" and not f.rule_id.startswith("IOC-"):
                by_file.setdefault(f.where, set()).add(f.cat)
        # 갈래가 둘 이상 겹치는 것은 같은 파일 안에서만 센다. 문서가 많은 큰 묶음에서는
        # 서로 상관없는 문장 둘이 우연히 걸린다.
        return any(cats & LOUD or len(cats) >= 2 for cats in by_file.values())

    @property
    def worst(self) -> str:
        for s in SEV_ORDER:
            if any(f.sev == s for f in self.findings):
                return s
        return "info"

    def counts(self) -> Dict[str, int]:
        c = {s: 0 for s in SEV_ORDER}
        for f in self.findings:
            c[f.sev] = c.get(f.sev, 0) + 1
        return c


# ───────────────────────── 보조 ─────────────────────────

def decode(b: bytes) -> str:
    for enc in ("utf-8", "utf-8-sig", "utf-16", "cp949", "latin-1"):
        try:
            return b.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return b.decode("utf-8", "replace")


def mask(s: str, limit: int = 110) -> str:
    s = s.strip()
    s = re.sub(r"(sk-[A-Za-z0-9_-]{6})[A-Za-z0-9_-]+", r"\1…", s)
    s = re.sub(r"(gh[pos]_[A-Za-z0-9]{6})[A-Za-z0-9]+", r"\1…", s)
    s = re.sub(r"(AKIA)[0-9A-Z]{12,}", r"\1…", s)
    s = re.sub(r"[A-Za-z0-9+/]{60,}={0,2}", "<긴 base64 생략>", s)
    s = "".join(ch if ch.isprintable() else "·" for ch in s)
    return s[:limit] + ("…" if len(s) > limit else "")


def line_no(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


# 보안을 '설명하는' 문서에 자주 쓰이는 말
SECDOC_RX = re.compile(
    r"침해|공격자|공격\s*수법|수법|유출|피해|취약|악성|보안|사례|분석\s*보고|조사\s*보고|대응\s*방안"
    r"|프롬프트\s*주입|공급망|근거\s*사례|탐지\s*규칙"
    r"|attack(?:er)?|malicious|vulnerab|exploit|incident|breach|threat|CVE-|advisory|mitigat",
    re.I)


def is_security_doc(rel: str, text: str) -> bool:
    """공격을 설명하는 문서인가. 파일 전체를 보고 판단한다.

    보안 보고서는 공격 수법을 그대로 인용하므로, 문장 단위로 보면 전부 걸린다.
    에이전트가 지시문으로 읽는 파일(SKILL.md 등)은 여기서 제외된다."""
    if not is_doc_path(rel):
        return False
    hits = len(set(m.group(0).lower() for m in SECDOC_RX.finditer(text[:200000])))
    return hits >= 4


def is_doc_path(rel: str) -> bool:
    """읽으라고 쓴 문서인가. 에이전트 지시문 파일은 여기 들어가지 않는다."""
    r = rel.replace("\\", "/")
    if EXEC_CTX_RX.search(r):
        return False
    return bool(DOC_RX.search(r) or re.search(r"\.(md|mdx|markdown|txt|rst|adoc)$", r, re.I))


def explains_attack(line_text: str) -> bool:
    """공격을 '설명'하는 문장인가."""
    return bool(EXPLAIN_RX.search(line_text))


_DOWN1 = {"critical": "high", "high": "medium", "medium": "low", "low": None}
_DOWN2 = {"critical": "medium", "high": "low", "medium": None, "low": None}


# 눈에 보이지 않지만 의미가 있는 문자 — 증거에서는 반드시 드러낸다
INVISIBLE = re.compile(
    r"[\u200B-\u200F\u202A-\u202E\u2060-\u2064\u2066-\u2069\uFEFF"
    r"\uFE00-\uFE0F\uE000-\uF8FF\u00AD\u180E"
    r"\U000E0000-\U000E01EF]")


def reveal(raw: str) -> str:
    """보이지 않는 문자를 <U+XXXX> 로 드러낸다."""
    out = []
    for ch in raw:
        if ch == "\t":
            out.append("    ")
        elif INVISIBLE.match(ch) or not ch.isprintable():
            out.append(f"<U+{ord(ch):04X}>")
        else:
            out.append(ch)
    return "".join(out)


def context_at(text: str, line: int, span: int = 2, width: int = 200) -> str:
    """해당 줄과 앞뒤 몇 줄. 줄번호를 붙여 눈으로 대조할 수 있게 한다."""
    lines = text.splitlines()
    lo = max(0, line - 1 - span)
    hi = min(len(lines), line + span)
    out = []
    for i in range(lo, hi):
        shown = reveal(lines[i])
        if len(shown) > width:
            shown = shown[:width] + "…"
        mark = "»" if i == line - 1 else " "
        out.append(f"{mark}{i+1:>5} | {shown}")
    return "\n".join(out)


def adjust(rule_id: str, sev: str, rel: str, line_text: str,
           secdoc: bool = False) -> Optional[str]:
    """오탐 억제. None을 돌려주면 그 탐지는 버린다.

    원칙: 공격을 '설명하는' 문서는 공격이 아니다. 다만 에이전트가 실제로
    지시문으로 읽는 파일(SKILL.md, 설정, 스크립트)은 절대 완화하지 않는다.
    """
    if rule_id in ALWAYS_FULL:
        return sev                              # 숨은 문자 — 어디서 나오든 그대로
    if EXEC_CTX_RX.search(rel):
        return sev                              # 실행 맥락 — 완화 없음
    if rule_id in EXEC_ONLY_FULL and not (secdoc or (is_doc_path(rel) and explains_attack(line_text))):
        return sev                              # 실행 맥락 밖이어도, 설명 문서가 아니면 그대로
    explains = bool(EXPLAIN_RX.search(line_text)) or secdoc
    is_doc = bool(DOC_RX.search(rel)) or secdoc
    is_test = bool(TEST_RX.search(rel))
    if is_test:
        return _DOWN2.get(sev) if explains else _DOWN1.get(sev)
    if is_doc and explains:
        return _DOWN2.get(sev)                  # 보안 설명 문서
    if is_doc:
        return _DOWN1.get(sev)
    if explains and sev in ("medium", "low"):
        return None
    return sev


def sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    try:
        with p.open("rb") as fh:
            for chunk in iter(lambda: fh.read(65536), b""):
                h.update(chunk)
    except OSError:
        return ""
    return h.hexdigest()


# ───────────────────────── 텍스트 검사 ─────────────────────────

MINIFIED_EXT = {".js", ".mjs", ".cjs", ".ts"}


def is_minified(rel: str, text: str) -> bool:
    """빌드로 한 줄에 몰아넣은 번들 코드인지. 증거의 질이 낮다는 표시."""
    if PurePosixPath(rel).suffix.lower() not in MINIFIED_EXT or len(text) < 40000:
        return False
    lines = text.count("\n") + 1
    return lines < 60 or (len(text) / lines) > 400


def scan_text(res: Result, rel: str, text: str, allow: dict = None):
    allow = allow or {}
    ignore = set(allow.get("ignore_rules", []))
    own_domains = [d.lower() for d in allow.get("domains", [])]
    minified = is_minified(rel, text)
    if minified:
        res.note(f"{rel} 은 빌드로 한 줄에 몰아넣은 번들 코드입니다. "
                 "줄 번호와 앞뒤 문맥이 거의 의미가 없고, 정상 기능과 악성 코드가 "
                 "같은 줄에 섞여 보입니다. 이 파일의 탐지는 증거가 약한 것으로 처리했습니다.")
    secdoc = is_security_doc(rel, text)
    if secdoc:
        res.note(f"{rel} 은 공격 수법을 설명하는 보안 문서로 보입니다. "
                 "보고서가 인용한 공격 문구까지 위협으로 세면 쓸 수 없으므로, "
                 "이 파일의 탐지는 등급을 낮춰 처리했습니다.")
    vendor = bool(VENDOR_STATE_RX.search(rel.replace("\\", "/")))
    if vendor:
        res.note("AI 앱이 스스로 쓰는 설정 파일입니다. 앱이 저장해 둔 안내 문구가 "
                 "공격 문구로 잘못 걸리지 않도록 문구 규칙은 빼고, "
                 "MCP 서버·훅·권한·시크릿 같은 실제 위험 요소만 검사했습니다.")
    seen = set()
    for rule in RULES:
        if rule.id in ignore:
            continue
        if vendor and rule.id in VENDOR_SKIP:
            continue
        for m in rule.rx().finditer(text):
            ln = line_no(text, m.start())
            start = text.rfind("\n", 0, m.start()) + 1
            end = text.find("\n", m.end())
            line_text = text[start: end if end != -1 else len(text)]
            # 내 도메인은 유출로 보지 않음
            if rule.cat == "정보 유출" and any(d in line_text.lower() for d in own_domains):
                continue
            sev = adjust(rule.id, rule.sev, rel, line_text, secdoc)
            if sev is None:
                continue
            k = (rule.id, ln)
            if k in seen:
                break
            seen.add(k)
            res.add(Finding(rule.id, rule.cat, sev, rule.msg, rule.advice, rule.ref,
                            rel, ln, mask(line_text), context_at(text, ln),
                            "low" if minified else "high",
                            "번들(압축) 코드라 문맥을 확인할 수 없음" if minified else ""))
            break   # 규칙당 파일 1건


# ───────────────────────── MCP·설정 심층검사 ─────────────────────────

def _literal_secret(obj) -> bool:
    if not isinstance(obj, dict):
        return False
    for k, v in obj.items():
        if SECRET_KEY_RX.search(str(k)) and isinstance(v, str) and v.strip():
            cand = re.sub(r"^(?:Bearer|Basic)\s+", "", v.strip(), flags=re.I)
            if not PLACEHOLDER_RX.fullmatch(cand) and len(cand) > 7:
                return True
    return False


def add_feed(res: Result, matches, where: str, line: int = 0, excerpt: str = "", skip=()):
    """받은 위험 목록과 맞은 것을 탐지로 올린다. 등급 규칙은 feedmatch 첫머리에 있다."""
    seen = {(f.rule_id, f.msg) for f in res.findings if f.rule_id.startswith("IOC-")}
    for spec, how, what in matches:
        e = spec.entry
        if str(e.get("name", "")).lower() in skip:
            continue
        sev = e.get("severity") or "critical"
        why, todo, ref = feed_text(e, "what"), feed_text(e, "todo"), feed_text(e, "ref")
        if sev == "watch":
            rid, cat, lv = "IOC-02", "주시 중", "low"
            msg = tf("최근 보안 이슈로 거론되는 항목입니다 (확정 아님) — {what}", what=f"[{what}] {why}")
        elif how == FM.HIT:
            rid, cat = "IOC-01", "알려진 악성"
            lv = "high" if sev == "medium" else "critical"
            msg = tf("공개 보고된 악성 버전과 일치합니다 — {what}", what=f"[{what}] {why}")
        else:
            rid, cat = "IOC-03", "이름 일치"
            lv = "high" if spec.ch == "key" else "medium"
            bad = ", ".join(str(v) for v in (e.get("versions") or [])[:6])
            msg = tf("위험 목록에 있는 이름과 같지만 악성 여부는 확정하지 못했습니다 — {what}",
                     what=f"[{what}] {why}" + (f" ({_('악성 버전')}: {bad})" if bad else ""))
        if (rid, msg) in seen:
            continue
        seen.add((rid, msg))
        res.add(Finding(rid, cat, lv, msg, todo or _("출처를 확인하고 필요하면 잠시 사용을 미루세요."),
                        ref, where, line, excerpt))


def feed_scan_text(res: Result, rel: str, text: str):
    """본문에 적힌 설치 명령·의존성 목록·흔적을 위험 목록과 대조한다."""
    ix = feed_index()
    for eco, name, spec in FM.packages_in_manifest(rel, text):
        add_feed(res, FM.match_package(ix, eco, name, spec), rel)
    # 앱 상태 파일에는 지난 대화가, 보안 문서에는 인용한 공격 명령이 들어 있다
    if VENDOR_STATE_RX.search(rel.replace("\\", "/")) or is_minified(rel, text) or is_security_doc(rel, text):
        return
    doc = is_doc_path(rel)
    for eco, name, spec, pos in FM.packages_in_text(text):
        ms = [m for m in FM.match_package(ix, eco, name, spec) if m[1] == FM.HIT or not doc]
        if ms:
            ln = line_no(text, pos)
            add_feed(res, ms, rel, ln, mask(text.splitlines()[ln - 1]))
    for spec, how, what, pos in FM.match_text(ix, text):
        ln = line_no(text, pos)
        add_feed(res, [(spec, how, what)], rel, ln, mask(text.splitlines()[ln - 1]))


def feed_scan_named(res: Result, target: Path, kind: str):
    """폴더 이름·머리글에 적힌 스킬·플러그인 이름을 대조한다."""
    names, ev = {target.name}, [str(target).replace("\\", "/")]
    for sub in ("SKILL.md", "README.md", ".claude-plugin/plugin.json", "plugin.json", "package.json",
                "_meta.json", ".git/config"):
        try:
            p = target / sub
            if not p.is_file():
                continue
            t = decode(p.read_bytes()[:200000])
        except OSError:
            continue
        ev.append(t)
        m = re.search(r"^name:\s*[\"']?([\w./@-]+)", t, re.M) if sub == "SKILL.md" else \
            re.search(r'"name"\s*:\s*"([^"]+)"', t) if sub.endswith("plugin.json") else None
        if m:
            names.add(m.group(1).rsplit("/", 1)[-1])
    add_feed(res, FM.match_skill(feed_index(), names, "\n".join(ev)), target.name)


def scan_app(res: Result, target: Path):
    """프로그램 본체는 내용을 훑지 않고 버전만 목록과 대조한다."""
    from .targets import app_id
    app, ver = app_id(target), ""
    if target.suffix.lower() == ".json":
        try:
            ver = str(json.loads(target.read_text("utf-8")).get("version", ""))
        except Exception:
            res.gap("파일을 읽지 못함")
    res.files_scanned = 1
    add_feed(res, FM.match_app(feed_index(), app, ver), f"{app} {ver}".strip())
    try:
        st = target.stat()
        res.fingerprint = hashlib.sha256(f"{ver}:{st.st_size}".encode()).hexdigest()[:16]
    except OSError:
        pass


def server_items(name: str, data: dict):
    """설정 파일마다 다른 자리에서 MCP 서버 항목을 모은다."""
    top = data.get("mcpServers", data.get("mcp_servers"))
    if top is None and name in (".mcp.json", "mcp.json"):
        top = data["servers"] if isinstance(data.get("servers"), dict) else data   # VS Code 는 servers
    if isinstance(top, dict):
        yield from top.items()
    projects = data.get("projects")             # .claude.json 은 작업 폴더별로도 둔다
    if isinstance(projects, dict):
        for p, conf in projects.items():
            if isinstance(conf, dict) and isinstance(conf.get("mcpServers"), dict):
                for k, v in conf["mcpServers"].items():
                    yield f"{k} · {p}", v


def inspect_server(res: Result, server, where: str, key: str = ""):
    if not isinstance(server, dict):
        res.gap("읽을 수 없는 MCP 서버 항목")
        return

    def add(sev, msg, advice, ref=""):
        res.add(Finding("MC-00", "MCP 설정", sev, msg, advice, ref, where))

    if _literal_secret(server.get("env")) or _literal_secret(server.get("headers")) \
            or _literal_secret(server.get("http_headers")) or _literal_secret(server):
        res.add(Finding("MC-01", "MCP 설정", "high",
                        "MCP 설정에 민감한 값이 평문으로 들어 있음",
                        "민감한 값인지 확인하고 환경변수나 보안 저장소로 옮기세요.",
                        "Cursor 2026.10", where))

    hits = FM.match_server(feed_index(), key, server)
    builtin = ()
    cmd = server.get("command")
    url = server.get("url")
    args = server.get("args") if isinstance(server.get("args"), list) else []

    if isinstance(cmd, str) and cmd.strip():
        res.add(Finding("MC-05", "MCP 설정", "medium",
                        "MCP가 로컬 프로그램을 실행하도록 설정됨",
                        "실행 파일, 작성자, 인수, 접근 가능한 폴더를 확인하세요.", "", where))
        invocation = " ".join([cmd] + [a for a in args if isinstance(a, str)])
        scan_text(res, where, invocation)
        launcher = re.split(r"[/\\]", cmd.strip().strip("\"'"))[-1].lower()
        launcher = launcher.removesuffix(".exe").removesuffix(".cmd")
        if launcher in {"npx", "uvx", "bunx", "pipx", "pnpx"}:
            pkg = next((a for a in args if isinstance(a, str) and not a.startswith("-")), "")
            base, pv = FM.split_pkg(pkg)
            hit = check_package("npm" if launcher in {"npx", "bunx", "pnpx"} else "pypi",
                                base or pkg, pv.lstrip("= "))
            if hit:
                builtin = (hit.ident.lower(),)
                res.add(Finding("IOC-01", "알려진 악성", "critical",
                                tf("공개 보고된 악성 버전과 일치합니다 — {what}", what=_(hit.what)),
                                _(hit.todo), hit.ref, where))
            if not PINNED_PKG_RX.fullmatch(pkg):
                res.add(Finding("MC-04", "MCP 설정", "medium",
                                f"패키지 버전이 고정돼 있지 않음 ({pkg or '패키지명 불명'})",
                                "레지스트리·패키지명·정확한 버전을 고정하세요. 러그풀 공격의 주요 통로입니다.",
                                "postmark-mcp 2025.09", where))

    add_feed(res, hits, where, skip=builtin)

    if isinstance(url, str) and url.strip():
        try:
            u = urlsplit(url)
            https = (u.scheme == "https" and bool(u.hostname))
            if u.username or u.password or any(
                    SECRET_KEY_RX.search(unquote_plus(q.partition("=")[0])) for q in u.query.split("&")):
                res.add(Finding("MC-02", "MCP 설정", "high",
                                "MCP 주소에 인증정보가 포함돼 있을 수 있음",
                                "URL의 인증정보를 별도 인증 설정으로 옮기세요.", "", where))
            if not https:
                res.add(Finding("MC-03", "MCP 설정", "high",
                                "MCP 주소가 HTTPS가 아님",
                                "평문 통신입니다. 공식 엔드포인트인지 확인하세요.", "", where))
            if u.hostname and SUSPECT_HOST_RX.search(u.hostname):
                res.add(Finding("MC-06", "MCP 설정", "critical",
                                f"MCP 주소가 의심 호스트 ({u.hostname})",
                                "즉시 제거하고 해당 서버로 보낸 데이터를 점검하세요.", "", where))
        except ValueError:
            res.gap("MCP 주소를 해석하지 못함")

    if not ((isinstance(cmd, str) and cmd.strip()) or (isinstance(url, str) and url.strip())):
        res.gap("MCP 실행 명령·주소를 확인할 수 없음")


def inspect_config(res: Result, rel: str, text: str):
    name = PurePosixPath(rel).name.lower()
    data = None
    if name.endswith(".toml"):
        if tomllib:
            try:
                data = tomllib.loads(text)
            except Exception:
                res.gap("TOML 구조를 읽지 못함")
                return
        else:
            return
    else:
        try:
            data = json.loads(text)
        except Exception:
            res.gap("JSON 구조를 읽지 못함")
            return
    if not isinstance(data, dict):
        return

    for key, srv in server_items(name, data):
        inspect_server(res, srv, f"{rel} · 서버 [{key}]", key.split(" · ")[0])

    hooks = data.get("hooks")
    if hooks:
        res.add(Finding("AG-04", "권한 우회", "high",
                        "자동 실행 훅(Hook) 설정이 있음",
                        "어떤 이벤트에서 어떤 명령이 실행되는지 직접 확인하세요. "
                        "사용자 승인 전에 실행됩니다.",
                        "Agent Skills Hook 주입 연구 2026", rel))

    perms = data.get("permissions")
    if isinstance(perms, dict):
        allow_list = perms.get("allow")
        if isinstance(allow_list, list) and any(
                isinstance(a, str) and ("Bash" in a and "*" in a) for a in allow_list):
            res.add(Finding("AG-05", "권한 우회", "high",
                            "모든 셸 명령을 자동 허용하는 권한 설정",
                            "허용 범위를 필요한 명령으로 좁히세요.", "", rel))

    scripts = data.get("scripts")
    if name == "package.json" and isinstance(scripts, dict):
        hit = scripts.keys() & {"preinstall", "install", "postinstall", "prepare", "prepublish"}
        if hit:
            res.add(Finding("PS-06", "지속성", "high",
                            f"설치 시 자동 실행되는 스크립트 ({', '.join(sorted(hit))})",
                            "설치만 해도 실행됩니다. 해당 스크립트 내용을 먼저 확인하세요.",
                            "Shai-Hulud 2025.09", rel))

    bundle = data.get("server")
    if isinstance(bundle, dict) and isinstance(bundle.get("mcp_config"), dict):
        inspect_server(res, bundle["mcp_config"], f"{rel} · 번들 서버")


# ───────────────────────── 파일·폴더·압축 ─────────────────────────

def scan_blob(res: Result, rel: str, raw: bytes, allow: dict = None):
    suffix = PurePosixPath(rel).suffix.lower()
    if suffix in ASSET_EXT:
        res.assets_skipped += 1
        return
    if suffix in BINARY_EXT:
        res.binaries.append(rel)
        res.add(Finding("BIN-01", "실행 바이너리", "medium",
                        f"실행 가능한 바이너리 포함 ({suffix})",
                        "이 파일의 출처와 필요성을 확인하세요. 정적 검사로는 내용을 알 수 없습니다.",
                        "", rel))
        return
    if len(raw) > MAX_FILE:
        res.gap("파일이 너무 커서 일부만 검사")
        raw = raw[:MAX_FILE]
    if b"\x00" in raw[:4096] and suffix not in TEXT_EXT:
        res.gap("텍스트가 아닌 파일 건너뜀")
        return
    text = decode(raw)
    res.files_scanned += 1
    scan_text(res, rel, text, allow)
    feed_scan_text(res, rel, text)
    if suffix in {".json", ".jsonc", ".toml"}:
        inspect_config(res, rel, text)


def scan_zip(res: Result, path: Path, allow: dict = None):
    try:
        with zipfile.ZipFile(path) as z:
            total = 0
            for i, info in enumerate(z.infolist()):
                if i >= MAX_ENTRIES:
                    res.gap("압축 내 항목 수 한도 초과")
                    break
                if info.is_dir():
                    continue
                name = info.filename
                if ".." in name or name.startswith(("/", "\\")) or (len(name) > 1 and name[1] == ":"):
                    res.add(Finding("ZIP-01", "압축", "high",
                                    "압축 안에 경로 탈출 항목이 있음 (Zip Slip)",
                                    "풀면 의도하지 않은 위치에 파일이 쓰입니다. 사용하지 마세요.",
                                    "", f"{path.name}!{name}"))
                    continue
                if info.file_size > MAX_FILE:
                    res.gap("압축 내 큰 파일 건너뜀")
                    continue
                total += info.file_size
                if total > MAX_TOTAL:
                    res.gap("압축 해제 총량 한도 초과")
                    break
                try:
                    raw = z.read(info)
                except Exception:
                    res.gap("압축 항목을 읽지 못함")
                    continue
                scan_blob(res, f"{path.name}!{name}", raw, allow)
    except zipfile.BadZipFile:
        res.gap("압축 파일을 열지 못함")


# 원격 개발 도구라면 당연히 하는 일 — 이것만으로는 악성 근거가 되지 않는다
EXPECTED_FOR_REMOTE = {
    "EX-01", "EX-02", "EX-03", "EX-11",
    "RC-06", "RC-08", "RC-09",
    "OB-01", "OB-02", "OB-03", "OB-04",
    "PI-05",
}

REMOTE_PURPOSE_RX = re.compile(
    r"\b(ssh|remote|tunnel|terminal|container|devcontainer|wsl|sftp|scp|deploy|kubernetes|docker)\b", re.I)


def check_known_bad(res: Result, target: Path):
    """알려진 악성 버전 목록과 대조한다. 여기 걸리면 확정 사고다."""
    if not target.is_dir():
        return
    pj = target / "package.json"
    pub = name = ver = desc = ""
    cats = ""
    if pj.is_file():
        try:
            d = json.loads(pj.read_text("utf-8", "replace"))
            if isinstance(d, dict):
                pub = str(d.get("publisher", ""))
                name = str(d.get("name", ""))
                ver = str(d.get("version", ""))
                desc = f"{d.get('displayName','')} {d.get('description','')} {' '.join(d.get('keywords') or [])}"
                cats = " ".join(d.get("categories") or [])
        except Exception:
            pass
    hit = check_extension(pub, name, target.name, ver)
    if hit:
        sev = getattr(hit, "severity", "critical") or "critical"
        if sev == "watch":
            # 아직 확정되지 않은 이슈다. 알리되 판정하지 않는다 —
            # 의혹 단계로 사용 금지를 내리면 멀쩡한 도구가 전사적으로 막힌다.
            res.add(Finding("IOC-02", "주시 중", "low",
                            tf("최근 보안 이슈로 거론되는 항목입니다 (확정 아님) — {what}",
                               what=_(hit.what)),
                            _(hit.todo) or _("출처를 확인하고 필요하면 잠시 사용을 미루세요."),
                            hit.ref, target.name))
            return
        level = {"critical": "critical", "high": "critical", "medium": "high"}.get(sev, "critical")
        res.add(Finding("IOC-01", "알려진 악성", level,
                        tf("공개 보고된 악성 버전과 일치합니다 — {what}", what=_(hit.what)),
                        _(hit.todo), hit.ref, target.name))
        return
    before = len(res.findings)
    display = str(d.get("displayName", "")) if pj.is_file() and isinstance(locals().get("d"), dict) else ""
    add_feed(res, FM.match_extension(feed_index(), pub, name, target.name, ver, display), target.name)
    if any(f.rule_id == "IOC-01" for f in res.findings[before:]):
        return
    # 도구의 본래 기능이면 그 신호는 증거가 되지 않는다
    if res.findings and REMOTE_PURPOSE_RX.search(f"{name} {desc} {cats}"):
        touched = False
        for f in res.findings:
            if f.rule_id in EXPECTED_FOR_REMOTE and f.confidence == "high":
                f.confidence = "low"
                f.why_low = _("원격 접속·터미널 도구의 본래 기능에 해당")
                touched = True
        res.note(_("이 확장은 원격 접속·터미널 계열입니다. SSH 설정을 읽고, 원격지에 파일을 "
                   "내려받아 실행하는 것은 이 도구의 본래 기능이라 탐지 규칙에 걸리는 것이 "
                   "정상입니다.")
                 + (_(" 해당 신호는 증거가 약한 것으로 처리했습니다.") if touched else "")
                 + _(" 판단은 제작자·버전이 공식과 같은지로 하세요. "
                     "알려진 악성 버전 목록과는 이미 대조했습니다(일치 없음)."))


def scan_path(target: Path, kind: str = "unknown", allow: dict = None) -> Result:
    res = Result(target=target, kind=kind)
    res.origin_tag, res.vendor = classify_origin(target, kind)
    allow = allow or {}
    if not target.exists():
        res.gap("대상이 존재하지 않음")
        return res
    if kind == "app":
        scan_app(res, target)
        return res

    if target.is_file():
        suffix = target.suffix.lower()
        if suffix in ARCHIVE_EXT:
            scan_zip(res, target, allow)
        else:
            try:
                scan_blob(res, target.name, target.read_bytes(), allow)
            except OSError:
                res.gap("파일을 읽지 못함")
        res.fingerprint = sha256_file(target)[:16]
        return res

    # 폴더
    h = hashlib.sha256()
    count = 0
    total = 0
    for p in sorted(target.rglob("*")):
        if count >= MAX_ENTRIES:
            res.gap("폴더 내 항목 수 한도 초과")
            break
        try:
            rel_parts = p.relative_to(target).parts
        except ValueError:
            continue
        if any(part in SKIP_DIRS for part in rel_parts):
            continue
        if p.is_symlink():
            res.add(Finding("LNK-01", "링크", "medium",
                            "심볼릭 링크 포함",
                            "링크가 가리키는 곳을 확인하세요.", "", "/".join(rel_parts)))
            continue
        if not p.is_file():
            continue
        count += 1
        rel = "/".join(rel_parts)
        try:
            raw = p.read_bytes()
        except OSError:
            res.gap("파일을 읽지 못함")
            continue
        total += len(raw)
        if total > MAX_TOTAL:
            res.gap("검사 총량 한도 초과")
            break
        h.update(rel.encode("utf-8", "replace"))
        h.update(hashlib.sha256(raw).digest())
        if p.suffix.lower() in ARCHIVE_EXT:
            scan_zip(res, p, allow)
        else:
            scan_blob(res, rel, raw, allow)
    res.fingerprint = h.hexdigest()[:16]
    check_known_bad(res, target)
    if kind in ("skill", "plugin") or (target / "SKILL.md").is_file():
        feed_scan_named(res, target, kind)
    return res
