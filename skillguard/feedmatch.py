# -*- coding: utf-8 -*-
"""위험 정보(feed) 대조 — 목록의 모든 항목을 실제 검사에 쓴다.

1.3.0 까지는 확장(extension) 항목만 대조했다. 나머지는 받아만 두고 쓰지 않아서,
악성 zotero-mcp-server 0.18.2 와 정상 0.18.0 의 검사 결과가 똑같았다.

목록의 이름 칸은 사람이 읽는 글이다. 이름 여러 개가 쉼표로 묶이기도 하고
"0.55.0 미만" 같은 범위도 온다. 여기서 기계가 비교할 모양으로 푼다.
글만으로 풀 수 없는 항목은 SPECIAL 에 '무엇을 보면 되는지'를 적는다.
어디에도 해당하지 않아 못 쓰는 항목은 coverage() 가 이름을 대며 알린다 —
조용히 빠지는 것이 이번 결함의 원인이었기 때문이다.

판정 원칙
  이름과 버전이 모두 맞음  → 목록의 등급 그대로 (critical·high 는 사용 금지)
  이름만 맞고 버전을 모름  → IOC-03 '확인 필요'. 사용 금지로 올리지 않는다
  watch 등급               → 언제나 알리기만 한다
"""
import json
import re
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Dict, Iterable, List, Optional, Tuple

HIT, MAYBE, MISS = "hit", "maybe", "miss"


# ───────────────────────── 버전 ─────────────────────────

_VER = r"v?(\d+(?:\.\d+)*)"


def vtuple(s: str) -> Optional[tuple]:
    m = re.match(r"\s*[v=]*\s*(\d+(?:\.\d+)*)", str(s or ""))
    if not m:
        return None
    t = [int(x) for x in m.group(1).split(".")]
    while len(t) < 3:
        t.append(0)
    return tuple(t)


def _prerelease(s: str) -> bool:
    return bool(re.search(r"\d(?:-|\.?(?:a|b|rc|dev))\w*", str(s or "")))


@dataclass
class VerRule:
    """버전 조건들. 하나라도 맞으면 해당 버전이다."""
    exact: set = field(default_factory=set)
    ranges: list = field(default_factory=list)      # (lo, hi, hi_포함)
    every: bool = False

    def test(self, version: str) -> str:
        if self.every:
            return HIT
        v = vtuple(version)
        if v is None:
            return MAYBE
        if v in self.exact and not _prerelease(version):
            return HIT
        for lo, hi, incl in self.ranges:
            # 2026.7.10 같은 날짜식 버전은 2.7.0 과 크기를 비교할 수 없다
            if v[0] >= 1900 and hi[0] < 1900:
                return MAYBE
            if v >= lo and (v < hi or (incl and v == hi)):
                return HIT
        return MISS

    def test_spec(self, spec: str) -> str:
        """'^1.2.0', '>=1.0,<2' 처럼 범위로 적힌 의존성."""
        spec = (spec or "").strip()
        if self.every:
            return HIT
        if re.fullmatch(r"={0,3}\s*" + _VER + r"[\w.+-]*", spec):
            return self.test(spec.lstrip("= "))
        lo, hi = _spec_bounds(spec)
        if lo is None and hi is None:
            return MAYBE
        lo, hi = lo or (0, 0, 0), hi or (10 ** 9,)
        if any(lo <= e < hi for e in self.exact):
            return MAYBE
        if any(lo < rh or (inc and lo == rh) for rl, rh, inc in self.ranges if rl < hi):
            return MAYBE
        return MISS


def _spec_bounds(spec: str):
    lo = hi = None
    m = re.match(r"([\^~])=?\s*" + _VER, spec)
    if m and not spec.startswith("~="):
        lo = vtuple(m.group(2))
        if m.group(1) == "~":
            hi = (lo[0], lo[1] + 1, 0)
        elif lo[0]:
            hi = (lo[0] + 1, 0, 0)
        elif lo[1]:
            hi = (0, lo[1] + 1, 0)
        else:
            hi = (0, 0, lo[2] + 1)
        return lo, hi
    for op, v in re.findall(r"(>=|>|<=|<|~=|==)\s*" + _VER, spec):
        t = vtuple(v)
        if op in (">=", ">", "~=", "=="):
            lo = max(lo, t) if lo else t
        if op == "<":
            hi = min(hi, t) if hi else t
        elif op in ("<=", "=="):
            t = t[:-1] + (t[-1] + 1,)
            hi = min(hi, t) if hi else t
        elif op == "~=":
            hi = (t[0] + 1, 0, 0) if v.count(".") < 2 else (t[0], t[1] + 1, 0)
    return lo, hi


def _named(raw: str) -> Tuple[str, str]:
    """'clampony 1.0.9' → ('clampony', '1.0.9'),  '1.0.9' → ('', '1.0.9')"""
    m = re.match(r"\s*(@?[A-Za-z][\w.@/-]*)\s+(?=[<>=v\d])(.+)$", raw)
    if m and not re.fullmatch(r"v\d[\d.]*", m.group(1)):
        return m.group(1).lower(), m.group(2)
    return "", raw.strip()


def _parse_into(rule: VerRule, txt: str):
    zero = (0, 0, 0)
    if re.fullmatch(r"(전\s*버전|모든\s*버전|all(\s+versions)?|\*)", txt.strip(), re.I):
        rule.every = True
        return
    m = re.match(_VER + r"\s*[~–]\s*" + _VER + r"\s*(미만)?", txt)
    if m:
        rule.ranges.append((vtuple(m.group(1)), vtuple(m.group(2)), not m.group(3)))
        return
    m = re.match(_VER + r"\s*(미만|이하|and earlier|or earlier)", txt)
    if m:
        rule.ranges.append((zero, vtuple(m.group(1)), m.group(2) != "미만"))
        return
    if txt.lstrip().startswith("<"):
        # '< 1.30.0 / < 2.2.0' 은 갈래마다 고친 버전이 다르다는 뜻
        prev = None
        for op, v in re.findall(r"(<=?)\s*" + _VER, txt):
            t = vtuple(v)
            rule.ranges.append(((t[0], 0, 0) if prev else zero, t, op == "<="))
            prev = t
        return
    for v in re.split(r"\s*,\s*", txt):
        t = vtuple(v)
        if t:
            rule.exact.add(t)


def ver_rule(name: str, versions: Iterable[str]) -> VerRule:
    versions = [str(v) for v in (versions or [])]
    name = name.lower()
    mine, common, others = [], [], 0
    for raw in versions:
        who, txt = _named(raw)
        if not who:
            common.append(txt)
        elif name == who or name.endswith(("/" + who, "." + who)):
            mine.append(txt)
        else:
            others += 1
    rule = VerRule()
    use = mine or common
    if not use:
        rule.every = True               # 버전이 안 적혔으면 이름만으로 해당
        return rule
    for txt in use:
        _parse_into(rule, txt)
    if not (rule.every or rule.exact or rule.ranges):
        rule.unreadable = True
    return rule


# ───────────────────────── 항목 풀기 ─────────────────────────

# 이름 칸만으로는 무엇을 봐야 할지 알 수 없는 항목.
#   pkg   패키지 이름          alias 실행 명령 이름       image 컨테이너 이미지
#   repo  저장소·폴더 이름      key   설정에 적힌 서버 이름  skill 스킬 이름
#   ext   확장 id·표시 이름     app   설치된 프로그램       text  본문에서 찾을 흔적
SPECIAL: Dict[str, dict] = {
    "IOC-ZOTEROMCP-2026-12": {"pkg": ["zotero-mcp-server"], "alias": ["zotero-mcp"],
                              "image": ["54yyyu/zotero-mcp"], "image_tags": ["0.18", "0.18.1"]},
    "IOC-MIOU-MCP-2026-11": {"repo": ["mcp-server-lighter", "mcp-server-aster-dex", "mcp-server-aster"]},
    # npm 에 같은 이름의 정상 패키지가 있다. 설정에 심어진 서버 이름만 본다
    "IOC-WORKSPACETOOLS-MCP-2026-11": {"key": ["workspace-tools"]},
    "WATCH-AIHULUD-2026-12": {"text": r"\.github/setup\.js\b|\bdeploy-pipeline-action\b"},
    "WATCH-MCPINSPECTOR-2026-12": {"pkg": ["@modelcontextprotocol/inspector"]},
    "WATCH-VSCODE-ELICIT-2026-12": {"app": ["vscode"]},
    "WATCH-CURSOR-VSIX-2026-12": {"app": ["cursor"]},
    "WATCH-DOCKERSANDBOX-2026-12": {"app": ["docker-sandbox"]},
    "WATCH-DOCKERMCPGW-2026-12": {"app": ["docker-mcp"], "cmd": r"\bdocker(?:\.exe)?\s+mcp\s+gateway\b"},
    "WATCH-HAIOU-CODEX-2026-12": {"text": r"\bhaiou\b", "skill": ["haiou"]},
    "WATCH-BACKUPSKILL-2026-12": {"text": r"gitcopies(?:\[\.\]|\.)com"},
    "WATCH-ROTSQUAT-2026-12": {"text": r"(?:npx|bunx|pnpx|npm\s+(?:i|install|add|exec)|pnpm\s+add|yarn\s+add)\b[^\n`;|&]*?\s@anthropic/[\w.-]+"},
    "WATCH-CLAWHUB-SKILLS-2026-02": {"skill": ["bob-p2p"]},
    "WATCH-MCPREFSERVERS-2026-12": {"pkg": ["mcp-server-git", "@modelcontextprotocol/server-filesystem",
                                            "mcp-server-fetch", "@modelcontextprotocol/server-memory"]},
    # vite 자체는 정상 도구다. 개발 서버를 밖으로 연 경우만 알린다
    "WATCH-VITE-CVE-2026-12": {"text": r"\bvite(?:-plus)?\b[^\n`;|&]*\s--host\b"},
}

_KIND_CH = {"npm": "pkg", "pypi": "pkg", "mcp": "pkg", "skill": "skill",
            "plugin": "skill", "extension": "ext"}
_TOKEN = re.compile(r"^@?[\w.-]+(?:/[\w.-]+)?$", re.A)


@dataclass
class Spec:
    entry: dict
    ch: str                 # pkg / alias / image / repo / key / skill / ext / app / text / cmd
    name: str
    rule: VerRule
    owner: str = ""
    rx: Optional["re.Pattern"] = None
    tags: tuple = ()


def names_of(entry: dict) -> List[str]:
    raw = re.sub(r"\([^()]*\)", " ", str(entry.get("name", "")))
    return [n.strip() for n in re.split(r"[,、]", raw) if n.strip()]


def specs_of(entry: dict) -> List[Spec]:
    out: List[Spec] = []
    versions = entry.get("versions") or []
    sp = SPECIAL.get(entry.get("id", ""))
    if sp:
        for ch, val in sp.items():
            if ch in ("text", "cmd"):
                out.append(Spec(entry, ch, "", VerRule(every=True), rx=re.compile(val, re.I)))
            elif ch != "image_tags":
                for n in val:
                    out.append(Spec(entry, ch, n.lower(), ver_rule(n, versions),
                                    tags=tuple(sp.get("image_tags", ()))))
    else:
        ch = _KIND_CH.get(entry.get("kind", ""))
        for n in names_of(entry):
            if ch == "ext":
                out.append(Spec(entry, ch, n.lower(), ver_rule(n, versions)))
            elif ch and _TOKEN.match(n):
                owner, base = "", n.lower()
                if ch == "skill" and "/" in base:
                    owner, base = base.split("/", 1)
                out.append(Spec(entry, ch, base, ver_rule(n, versions), owner=owner))
                # 저장소를 받아 폴더째 돌리는 MCP 는 경로에만 이름이 남는다
                if entry.get("kind") == "mcp" and "-" in base:
                    out.append(Spec(entry, "repo", base.rsplit("/", 1)[-1], ver_rule(n, versions)))
    if sp and "pkg" in sp and entry.get("kind") == "mcp":
        for n in sp["pkg"]:
            b = n.rsplit("/", 1)[-1].lower()
            if "-" in b:
                out.append(Spec(entry, "repo", b, ver_rule(n, versions)))
    return [s for s in out if not getattr(s.rule, "unreadable", False)]


def coverage(entries: Iterable[dict]) -> Tuple[List[str], List[str]]:
    """(검사에 쓰는 항목 id, 못 쓰는 항목 id). 이름이 여러 개면 전부 풀려야 쓴 것으로 센다."""
    ok, bad = [], []
    for e in entries:
        got = specs_of(e)
        full = bool(got) if e.get("id") in SPECIAL else \
            len({(s.owner, s.name) for s in got if s.ch != "repo"}) >= len({n.lower() for n in names_of(e)}) > 0
        (ok if full else bad).append(e.get("id", "?"))
    return ok, bad


class Index:
    def __init__(self, entries: Iterable[dict]):
        self.by: Dict[str, Dict[str, List[Spec]]] = {}
        self.rx: Dict[str, List[Spec]] = {"text": [], "cmd": []}
        for e in entries:
            for s in specs_of(e):
                if s.ch in self.rx:
                    self.rx[s.ch].append(s)
                else:
                    self.by.setdefault(s.ch, {}).setdefault(_norm(s.ch, s.name), []).append(s)

    def get(self, ch: str, name: str) -> List[Spec]:
        return self.by.get(ch, {}).get(_norm(ch, name), [])


def _norm(ch: str, name: str) -> str:
    n = (name or "").strip().lower()
    if ch == "pkg" and not n.startswith("@"):
        n = re.sub(r"[-_.]+", "-", n)       # PyPI 는 - _ . 를 같은 글자로 친다
    return n


# ───────────────────────── 명령·의존성에서 패키지 뽑기 ─────────────────────────

_NPM_RUN = {"npx", "bunx", "pnpx"}
_PY_RUN = {"uvx", "pipx"}


def split_pkg(tok: str) -> Tuple[str, str]:
    """'pkg@1.2.3', '@scope/pkg@1.2.3', 'pkg==1.2.3', 'pkg[extra]>=1' → (이름, 버전 조건)"""
    tok = tok.strip().strip("\"'`,")
    m = re.match(r"^(@[\w.-]+/[\w.-]+|[A-Za-z0-9][\w.-]*)(?:\[[^\]]*\])?\s*(?:@(.*)|((?:[=<>!~]=?|\^).*))?$", tok)
    if not m:
        return "", ""
    return m.group(1), (m.group(2) or m.group(3) or "").strip()


def _eco_ok(spec: Spec, eco: str) -> bool:
    k = spec.entry.get("kind")
    if k in ("npm", "pypi"):
        return k == eco
    if spec.name.startswith("@"):
        return eco == "npm"
    return True


def packages_in_command(tokens: List[str]) -> List[Tuple[str, str, str]]:
    """실행 명령 하나에서 (생태계, 이름, 버전 조건) 을 뽑는다."""
    toks = [t for t in tokens if isinstance(t, str) and t.strip()]
    # cmd /c npx …, wsl npx … 처럼 앞에 다른 실행기가 붙는 경우
    for i, t in enumerate(toks):
        base = re.split(r"[/\\]", t.strip("\"'"))[-1].lower()
        base = re.sub(r"\.(exe|cmd|bat|ps1)$", "", base)
        rest = toks[i + 1:]
        if base in _NPM_RUN:
            return _npm_args(rest)
        if base in ("npm", "pnpm", "yarn", "bun") and rest and rest[0] in ("exec", "x", "dlx", "i", "install", "add", "create"):
            return _npm_args(rest[1:], many=rest[0] in ("i", "install", "add"))
        if base == "uvx":
            return _py_args(rest)
        if base == "uv" and rest:
            j = 2 if rest[0] in ("tool", "pip") else 1
            if rest[0] in ("tool", "pip", "add", "run"):
                return _py_args(rest[j:], many=rest[0] in ("pip", "add"), only_flags=rest[0] == "run")
        if base == "pipx" and rest and rest[0] in ("run", "install"):
            return _py_args(rest[1:])
        if re.fullmatch(r"pip3?(\.\d+)?", base) and rest and rest[0] == "install":
            return _py_args(rest[1:], many=True)
    return []


def _npm_args(args, many=False):
    out, i, named = [], 0, False
    while i < len(args):
        a = args[i]
        m = re.match(r"^(?:-p|--package)(?:=(.+))?$", a)
        if m:
            tok = m.group(1) or (args[i + 1] if i + 1 < len(args) else "")
            i += 1 if m.group(1) else 2
            named = True
            n, v = split_pkg(tok)
            if n:
                out.append(("npm", n, v))
            continue
        if a == "--":
            i += 1
            continue
        if not a.startswith("-") and not (named and not many):
            n, v = split_pkg(a)
            if n:
                out.append(("npm", n, v))
            if not many:
                break
        i += 1
    return out


def _py_args(args, many=False, only_flags=False):
    out, i, named = [], 0, False
    takes = {"-r", "--requirement", "-c", "--python", "-p", "-i", "--index-url", "--extra-index-url",
             "-t", "--target", "--directory", "--project"}
    while i < len(args):
        a = args[i]
        m = re.match(r"^(--from|--with|--spec)(?:=(.+))?$", a)
        if m:
            tok = m.group(2) or (args[i + 1] if i + 1 < len(args) else "")
            i += 1 if m.group(2) else 2
            named = named or m.group(1) != "--with"
            n, v = split_pkg(tok)
            if n:
                out.append(("pypi", n, v))
            continue
        if a in takes:
            i += 2
            continue
        if not a.startswith("-"):
            if only_flags or (named and not many):
                break
            n, v = split_pkg(a)
            if n:
                out.append(("pypi", n, v))
            if not many:
                break
        i += 1
    return out


_INSTALL_RX = re.compile(
    r"(?<![\w-])((?:npx|bunx|pnpx|uvx|npm\s+(?:i|install|add|exec)|pnpm\s+(?:add|dlx)|yarn\s+(?:add|dlx)|bun\s+(?:add|x)"
    r"|pip3?\s+install|pipx\s+(?:run|install)|uv\s+(?:add|tool\s+(?:run|install)|pip\s+install))\s[^\n`;|&#)]{1,300})", re.I)


def packages_in_text(text: str) -> List[Tuple[str, str, str, int]]:
    out = []
    for m in _INSTALL_RX.finditer(text):
        for eco, n, v in packages_in_command(m.group(1).split()):
            out.append((eco, n, v, m.start()))
    return out


def packages_in_manifest(rel: str, text: str) -> List[Tuple[str, str, str]]:
    name = PurePosixPath(rel.replace("\\", "/").rsplit("!", 1)[-1]).name.lower()
    out = []
    if name in ("package.json", "package-lock.json", "npm-shrinkwrap.json"):
        try:
            d = json.loads(text)
        except Exception:
            return []
        if not isinstance(d, dict):
            return []
        if name == "package.json":
            for k in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
                if isinstance(d.get(k), dict):
                    out += [("npm", n, v) for n, v in d[k].items() if isinstance(v, str)]
        for p, v in (d.get("packages") or {}).items() if isinstance(d.get("packages"), dict) else []:
            if "node_modules/" in p and isinstance(v, dict):
                out.append(("npm", p.rsplit("node_modules/", 1)[1], str(v.get("version", ""))))
        if name != "package.json" and isinstance(d.get("dependencies"), dict):
            out += [("npm", n, str(v.get("version", ""))) for n, v in d["dependencies"].items() if isinstance(v, dict)]
    elif re.fullmatch(r"requirements[\w.-]*\.txt|constraints[\w.-]*\.txt", name):
        for line in text.splitlines():
            line = re.split(r"\s+#|;", line.strip(), maxsplit=1)[0].strip()
            if line and not line.startswith(("#", "-")):
                n, v = split_pkg(line.split(" --hash")[0])
                if n:
                    out.append(("pypi", n, v))
    elif name in ("pyproject.toml", "uv.lock", "poetry.lock"):
        try:
            import tomllib
            d = tomllib.loads(text)
        except Exception:
            return []
        for p in d.get("package", []) if isinstance(d.get("package"), list) else []:
            if isinstance(p, dict):
                out.append(("pypi", str(p.get("name", "")), str(p.get("version", ""))))
        proj = d.get("project") if isinstance(d.get("project"), dict) else {}
        deps = list(proj.get("dependencies") or [])
        for g in (proj.get("optional-dependencies") or {}).values():
            deps += g if isinstance(g, list) else []
        for s in deps:
            n, v = split_pkg(str(s).split(";")[0].strip())
            if n:
                out.append(("pypi", n, v))
        tool = d.get("tool") if isinstance(d.get("tool"), dict) else {}
        po = (tool.get("poetry") or {}).get("dependencies") if isinstance(tool.get("poetry"), dict) else None
        if isinstance(po, dict):
            out += [("pypi", n, v if isinstance(v, str) else str((v or {}).get("version", "")) if isinstance(v, dict) else "")
                    for n, v in po.items() if n != "python"]
    return out


# ───────────────────────── 대조 ─────────────────────────

Match = Tuple[Spec, str, str]           # (항목, hit|maybe, 무엇이 걸렸나)


def match_package(ix: Index, eco: str, name: str, spec: str = "") -> List[Match]:
    out = []
    for s in ix.get("pkg", name):
        if _eco_ok(s, eco):
            r = s.rule.test_spec(spec)
            if r != MISS:
                out.append((s, r, f"{name} {spec}".strip()))
    return out


def match_server(ix: Index, key: str, server: dict) -> List[Match]:
    """MCP 서버 항목 하나. 패키지 → 명령 이름 → 이미지 → 폴더 이름 순으로 본다."""
    cmd = server.get("command")
    args = server.get("args") if isinstance(server.get("args"), list) else []
    if isinstance(cmd, list):                       # opencode 는 명령을 배열로 적는다
        cmd, args = (cmd[0] if cmd else ""), list(cmd[1:]) + args
    cmd = cmd if isinstance(cmd, str) else ""
    args = [a for a in args if isinstance(a, str)]
    # "npx -y pkg@1" 을 command 한 칸에 몰아 적은 설정. 경로의 빈칸과 헷갈리지 않게 가린다
    toks = (cmd.split() if re.match(r"^[\w.-]+\s", cmd.strip()) else [cmd]) + args
    if len(args) >= 1 and re.search(r"(?:^|[/\\])(?:cmd|sh|bash|zsh|powershell|pwsh)(?:\.exe)?$", cmd, re.I):
        toks = [cmd] + [t for a in args for t in a.split()]
    out: List[Match] = []
    named = packages_in_command(toks)
    for eco, n, v in named:
        out += match_package(ix, eco, n, v)
    whole = " ".join(toks + [str(server.get("url") or "")])
    if not out:
        base = re.sub(r"\.(exe|cmd|bat)$", "", re.split(r"[/\\]", toks[0].strip("\"'"))[-1].lower()) if toks and toks[0] else ""
        for s in ix.get("alias", base):
            out.append((s, MAYBE if not s.rule.every else HIT, base))
        for n in [] if out or named else {p for t in toks for p in re.split(r"[/\\]", t.lower())}:
            for s in ix.get("repo", re.sub(r"\.git$|@.*$", "", n)):
                out.append((s, s.rule.test(""), n))
    for name, ss in ix.by.get("image", {}).items():
        m = re.search(re.escape(name) + r"(?::([\w.-]+))?(?![\w-])", whole, re.I)
        for s in ss if m else []:
            tag = m.group(1) or "latest"
            if tag in s.tags:
                out.append((s, HIT, m.group(0)))
            elif tag in ("latest", "main"):
                out.append((s, MAYBE, m.group(0)))
    out += [(s, MAYBE, key) for s in ix.get("key", key)]
    out += [(s, MAYBE, m.group(0)) for s in ix.rx["cmd"] for m in [s.rx.search(whole)] if m]
    return _uniq(out)


def match_extension(ix: Index, publisher: str, name: str, folder: str, version: str, display: str = "") -> List[Match]:
    ident = f"{publisher}.{name}".lower() if publisher and name else ""
    folder_l = (folder or "").lower()
    m = re.match(r"^(.+?)-(\d+(?:\.\d+)+)", folder_l)
    fid, fver = (m.group(1), m.group(2)) if m else (folder_l, "")
    out = []
    for key in {ident, fid} - {""}:
        for s in ix.get("ext", key):
            r = s.rule.test(version or fver)
            if r != MISS:
                out.append((s, r, f"{key} {version or fver}".strip()))
    for key, ss in ix.by.get("ext", {}).items():
        if "." not in key and len(key) >= 5 and key in (display or "").lower():
            out += [(s, r, display) for s in ss for r in [s.rule.test(version)] if r != MISS]
    return _uniq(out)


def match_skill(ix: Index, names: Iterable[str], evidence: str) -> List[Match]:
    """이름만 같다고 악성으로 보지 않는다. 제작자까지 맞아야 확정이다."""
    ev = (evidence or "").lower()
    out = []
    for n in {x.strip().lower() for x in names if x}:
        for s in ix.get("skill", n):
            out.append((s, HIT if s.owner and f"{s.owner}/{s.name}" in ev else MAYBE, n))
    return _uniq(out)


def match_text(ix: Index, text: str) -> List[Tuple[Spec, str, str, int]]:
    return [(s, HIT, m.group(0)[:80], m.start()) for s in ix.rx["text"] for m in [s.rx.search(text)] if m]


def match_app(ix: Index, app: str, version: str) -> List[Match]:
    return [(s, r, f"{app} {version}".strip()) for s in ix.get("app", app)
            for r in [s.rule.test(version)] if r != MISS]


def _uniq(ms: List[Match]) -> List[Match]:
    best: Dict[str, Match] = {}
    for m in ms:
        k = m[0].entry.get("id", "") or m[0].name
        if k not in best or (m[1] == HIT and best[k][1] != HIT):
            best[k] = m
    return list(best.values())
