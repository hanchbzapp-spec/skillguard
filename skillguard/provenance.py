# -*- coding: utf-8 -*-
"""제작자·출처 추적.

누가 만들었는지는 공급망 보안의 핵심 판단 재료다.
ClawHub 사태(2026.02)는 '1주일 넘은 GitHub 계정이면 누구나 게시 가능'한
구조에서 계정 12개가 악성 스킬 1,184개를 올린 사건이었다.
"""
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional
from urllib.parse import urlsplit

try:
    import tomllib
except ImportError:
    tomllib = None

MAX_READ = 256 * 1024

# 신뢰 등급
TRUST_KO = {"known": "확인됨", "partial": "일부 확인", "unknown": "불명"}


@dataclass
class Origin:
    label: str = ""           # 무엇에 대한 출처인지
    author: str = ""          # 제작자
    publisher: str = ""       # 게시자(마켓 기준)
    version: str = ""
    repo: str = ""            # 저장소 주소
    homepage: str = ""
    source: str = ""          # npm:pkg@1.2.3 / https://host / 로컬 명령
    evidence: str = ""        # 어느 파일에서 읽었는지
    notes: List[str] = field(default_factory=list)   # 신뢰 단서

    @property
    def who(self) -> str:
        for v in (self.publisher, self.author):
            if v:
                return v
        return ""

    @property
    def trust(self) -> str:
        has_who = bool(self.who)
        has_link = bool(self.repo or self.homepage)
        if has_who and has_link:
            return "known"
        if has_who or has_link:
            return "partial"
        return "unknown"

    @property
    def trust_ko(self) -> str:
        return TRUST_KO[self.trust]


def _read(p: Path) -> str:
    try:
        if p.stat().st_size > MAX_READ:
            return ""
        raw = p.read_bytes()
    except OSError:
        return ""
    for enc in ("utf-8", "utf-8-sig", "cp949", "latin-1"):
        try:
            return raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
    return ""


def _person(v) -> str:
    """package.json 의 author 는 문자열일 수도 객체일 수도 있다."""
    if isinstance(v, str):
        return v.strip()
    if isinstance(v, dict):
        name = str(v.get("name", "")).strip()
        mail = str(v.get("email", "")).strip()
        url = str(v.get("url", "")).strip()
        out = name
        if mail:
            out = f"{out} <{mail}>" if out else mail
        if url and not out:
            out = url
        return out
    if isinstance(v, list) and v:
        return ", ".join(filter(None, (_person(x) for x in v[:3])))
    return ""


def _repo(v) -> str:
    if isinstance(v, str):
        return v.strip()
    if isinstance(v, dict):
        return str(v.get("url", "")).strip()
    return ""


def _clean_git_url(u: str) -> str:
    u = re.sub(r"^git\+", "", u.strip())
    u = re.sub(r"\.git$", "", u)
    u = re.sub(r"^git@([^:]+):", r"https://\1/", u)
    return u


def _frontmatter(text: str) -> dict:
    """SKILL.md 등의 YAML 머리말을 단순 파싱한다(평평한 key: value만)."""
    m = re.match(r"^\ufeff?---\r?\n(.*?)\r?\n---\s*(?:\r?\n|$)", text, re.DOTALL)
    if not m:
        return {}
    out = {}
    for line in m.group(1).splitlines():
        if not line.strip() or line.lstrip().startswith("#") or line.startswith((" ", "\t", "-")):
            continue
        k, sep, v = line.partition(":")
        if not sep:
            continue
        out[k.strip().lower()] = v.strip().strip("\"'")
    return out


def _git_remote(root: Path) -> str:
    cfg = root / ".git" / "config"
    if not cfg.is_file():
        return ""
    text = _read(cfg)
    m = re.search(r'\[remote "origin"\][^\[]*?url\s*=\s*(\S+)', text, re.DOTALL)
    return _clean_git_url(m.group(1)) if m else ""


def _from_package_json(p: Path, o: Origin):
    try:
        d = json.loads(_read(p) or "{}")
    except Exception:
        return
    if not isinstance(d, dict):
        return
    o.publisher = o.publisher or str(d.get("publisher", "")).strip()
    o.author = o.author or _person(d.get("author")) or _person(d.get("maintainers")) or _person(d.get("contributors"))
    o.version = o.version or str(d.get("version", "")).strip()
    o.repo = o.repo or _clean_git_url(_repo(d.get("repository")))
    o.homepage = o.homepage or str(d.get("homepage", "")).strip()
    if not o.label:
        o.label = str(d.get("displayName") or d.get("name") or "").strip()
    if d.get("name") and not o.source:
        o.source = f"npm: {d['name']}" + (f"@{o.version}" if o.version else "")
    o.evidence = o.evidence or p.name


def _from_plugin_json(p: Path, o: Origin):
    try:
        d = json.loads(_read(p) or "{}")
    except Exception:
        return
    if not isinstance(d, dict):
        return
    o.label = o.label or str(d.get("name", "")).strip()
    o.author = o.author or _person(d.get("author"))
    o.version = o.version or str(d.get("version", "")).strip()
    o.repo = o.repo or _clean_git_url(_repo(d.get("repository")))
    o.homepage = o.homepage or str(d.get("homepage", "")).strip()
    o.evidence = o.evidence or "plugin.json"


def _skill_origin(root: Path) -> Origin:
    o = Origin()
    for cand in ("SKILL.md", "skill.md"):
        f = root / cand
        if f.is_file():
            fm = _frontmatter(_read(f))
            o.label = fm.get("name", "") or root.name
            o.author = fm.get("author", "") or fm.get("maintainer", "") or fm.get("owner", "")
            o.version = fm.get("version", "")
            o.repo = _clean_git_url(fm.get("repository", "") or fm.get("repo", "") or fm.get("source", ""))
            o.homepage = fm.get("homepage", "") or fm.get("url", "")
            o.evidence = cand
            break
    for extra, fn in ((root / ".claude-plugin" / "plugin.json", _from_plugin_json),
                      (root / "plugin.json", _from_plugin_json),
                      (root / "package.json", _from_package_json)):
        if extra.is_file():
            fn(extra, o)
    if not o.repo:
        o.repo = _git_remote(root)
        if o.repo:
            o.evidence = (o.evidence + " + .git/config").strip(" +")
    o.label = o.label or root.name
    return o


def _plugin_origin(root: Path) -> Origin:
    o = Origin()
    for p, fn in ((root / ".claude-plugin" / "plugin.json", _from_plugin_json),
                  (root / "plugin.json", _from_plugin_json),
                  (root / "package.json", _from_package_json)):
        if p.is_file():
            fn(p, o)
    if not o.repo:
        o.repo = _git_remote(root)
    o.label = o.label or root.name
    return o


def _extension_origin(root: Path) -> Origin:
    o = Origin()
    pj = root / "package.json"
    if pj.is_file():
        _from_package_json(pj, o)
    if o.publisher and o.label:
        o.source = f"확장 마켓: {o.publisher}.{root.name.split('-')[0]}" if not o.source else o.source
    if not o.repo:
        o.repo = _git_remote(root)
    o.label = o.label or root.name
    return o


def _server_origin(name: str, srv: dict, where: str) -> Origin:
    o = Origin(label=name, evidence=where)
    if not isinstance(srv, dict):
        return o
    url = srv.get("url")
    cmd = srv.get("command")
    args = [a for a in (srv.get("args") or []) if isinstance(a, str)]

    if isinstance(url, str) and url.strip():
        try:
            host = urlsplit(url).hostname or ""
        except ValueError:
            host = ""
        o.source = f"원격 서버: {host}" if host else "원격 서버"
        o.homepage = f"https://{host}" if host else ""
        o.notes.append("원격 서버는 운영 주체를 파일에서 확인할 수 없습니다")
        return o

    if isinstance(cmd, str) and cmd.strip():
        launcher = re.split(r"[/\\]", cmd.strip().strip("\"'"))[-1].lower()
        launcher = launcher.removesuffix(".exe").removesuffix(".cmd")
        pkg = next((a for a in args if not a.startswith("-")), "")
        if launcher in {"npx", "pnpx", "bunx"}:
            o.source = f"npm: {pkg}" if pkg else "npm"
            if pkg and "@" in pkg.lstrip("@"):
                o.version = pkg.rsplit("@", 1)[-1]
            else:
                o.notes.append("버전이 고정돼 있지 않아 다음 실행 때 내용이 바뀔 수 있습니다")
            base = pkg.rsplit("@", 1)[0] if pkg.lstrip("@").count("@") else pkg
            if base:
                o.homepage = f"https://www.npmjs.com/package/{base}"
        elif launcher in {"uvx", "pipx"}:
            o.source = f"PyPI: {pkg}" if pkg else "PyPI"
            if pkg:
                o.homepage = f"https://pypi.org/project/{pkg.split('==')[0]}/"
            if "==" not in pkg:
                o.notes.append("버전이 고정돼 있지 않아 다음 실행 때 내용이 바뀔 수 있습니다")
        else:
            o.source = f"로컬 실행: {cmd}"
            o.notes.append("로컬 파일을 실행합니다. 그 파일의 출처를 직접 확인하세요")
    return o


def _config_origins(path: Path) -> List[Origin]:
    name = path.name.lower()
    text = _read(path)
    if not text:
        return []
    data = None
    if name.endswith(".toml"):
        if tomllib:
            try:
                data = tomllib.loads(text)
            except Exception:
                return []
    else:
        try:
            data = json.loads(text)
        except Exception:
            return []
    if not isinstance(data, dict):
        return []
    servers = data.get("mcpServers", data.get("mcp_servers"))
    if servers is None and name in (".mcp.json", "mcp.json"):
        servers = data
    out = []
    if isinstance(servers, dict):
        for key, srv in servers.items():
            out.append(_server_origin(key, srv, path.name))
    return out


def collect(target: Path, kind: str) -> List[Origin]:
    """검사 대상의 제작자·출처를 모은다."""
    try:
        if kind == "mcp-config" or (target.is_file() and target.suffix.lower() in {".json", ".toml"}):
            got = _config_origins(target)
            if got:
                return got
            return [Origin(label=target.name, evidence=target.name,
                           notes=["이 설정 파일에는 MCP 서버 항목이 없습니다"])]
        if not target.is_dir():
            return [Origin(label=target.name, evidence=target.name,
                           notes=["단일 파일이라 제작자 정보가 없습니다"])]
        if kind == "plugin":
            o = _plugin_origin(target)
        elif kind == "extension":
            o = _extension_origin(target)
        else:
            o = _skill_origin(target)
    except OSError:
        return [Origin(label=target.name, notes=["읽는 중 오류가 나 출처를 확인하지 못했습니다"])]

    if not o.who:
        o.notes.append("제작자가 적혀 있지 않습니다")
    if not (o.repo or o.homepage):
        o.notes.append("저장소나 홈페이지 주소가 없어 출처를 확인할 수 없습니다")
    return [o]
