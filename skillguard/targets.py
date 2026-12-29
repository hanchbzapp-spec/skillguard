# -*- coding: utf-8 -*-
"""이 PC에 설치된 AI 스킬·에이전트·커맨드·플러그인·MCP 설정 위치를 찾는다."""
import os
import threading
from pathlib import Path
from typing import List, Tuple

MAX_PROJECT_DEPTH = 4     # 프로젝트 폴더에서 .claude 등을 찾아 내려갈 깊이
SKIP = {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build",
        ".next", "target", "vendor", ".tmp.driveupload", ".data"}


# 검사 분류 — 사용자가 나눠서 돌릴 수 있는 단위
GROUPS = [
    ("skill",     "스킬",          ("skill",)),
    ("agent",     "에이전트·커맨드", ("agent", "command", "출력 스타일", "규칙", "프롬프트")),
    ("plugin",    "플러그인",       ("plugin",)),
    ("mcp",       "MCP·설정",      ("mcp-config", "hook")),
    ("extension", "IDE 확장",      ("extension", "app")),
]
GROUP_OF = {k: gid for gid, _, kinds in GROUPS for k in kinds}
GROUP_NAME = {gid: name for gid, name, _ in GROUPS}


def group_of(kind: str) -> str:
    return GROUP_OF.get(kind, "기타")


def count_by_group(conf: dict = None) -> dict:
    out = {gid: 0 for gid, _, _ in GROUPS}
    for _, k in enumerate_targets(conf):
        g = group_of(k)
        out[g] = out.get(g, 0) + 1
    return out


def _home() -> Path:
    return Path.home()


def _appdata() -> Path:
    return Path(os.environ.get("APPDATA", _home() / "AppData" / "Roaming"))


# ───────── 에이전트 루트 (~/.claude 등) ─────────

def agent_homes() -> List[Path]:
    out = []
    for p in (_home() / ".claude", _home() / ".config" / "claude",
              _home() / ".codex", _home() / ".gemini", _home() / ".cursor"):
        if p.is_dir():
            out.append(p)
    return out


def _md_items(base: Path, sub: str, kind: str, out: list):
    """지시문 파일 모음(에이전트·커맨드 등). 하위 폴더까지 본다."""
    d = base / sub
    if not d.is_dir():
        return
    try:
        for p in sorted(d.rglob("*")):
            if p.is_file() and p.suffix.lower() in (".md", ".mdc", ".markdown", ".txt", ".toml"):
                out.append((p, kind))
    except OSError:
        pass


# ───────── 각 항목 수집 ─────────

def skill_parents(roots: List[Path]) -> List[Path]:
    out = []
    for r in roots:
        for sub in ("skills", ".claude/skills"):
            d = r / sub if not str(sub).startswith(".claude") else r / ".claude" / "skills"
            if d.is_dir() and d not in out:
                out.append(d)
    return out


def plugin_dirs() -> List[Path]:
    out = []
    base = _home() / ".claude" / "plugins"
    for sub in ("marketplaces", "cache", "repos", ""):
        d = base / sub if sub else base
        if d.is_dir():
            out.append(d)
    return out


def config_files(roots: List[Path]) -> List[Path]:
    cands = [
        _appdata() / "Claude" / "claude_desktop_config.json",
        _home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json",
        _home() / ".config" / "Claude" / "claude_desktop_config.json",
        _home() / ".claude.json",
        _home() / ".claude" / "settings.json",
        _home() / ".claude" / "settings.local.json",
        _home() / ".cursor" / "mcp.json",
        _home() / ".codeium" / "windsurf" / "mcp_config.json",
        _home() / ".codex" / "config.toml",
        _home() / ".gemini" / "settings.json",
        _appdata() / "Code" / "User" / "mcp.json",
    ]
    for r in roots:
        cands += [
            r / ".mcp.json", r / "mcp.json",
            r / ".claude" / "settings.json", r / ".claude" / "settings.local.json",
            r / ".cursor" / "mcp.json", r / ".vscode" / "mcp.json",
            r / "CLAUDE.md", r / "AGENTS.md", r / ".cursorrules",
            r / ".github" / "copilot-instructions.md",
        ]
    seen, out = set(), []
    for p in cands:
        try:
            if p.is_file() and p.resolve() not in seen:
                seen.add(p.resolve())
                out.append(p)
        except OSError:
            continue
    return out


def extension_dirs() -> List[Path]:
    out = []
    for base in (_home() / ".vscode" / "extensions",
                 _home() / ".vscode-insiders" / "extensions",
                 _home() / ".cursor" / "extensions",
                 _home() / ".windsurf" / "extensions",
                 _appdata() / "Claude" / "Claude Extensions"):
        if base.is_dir():
            out.append(base)
    return out


def app_targets() -> List[Path]:
    """위험 목록이 '버전' 을 묻는 프로그램 본체. 버전이 적힌 파일 하나만 본다."""
    local = Path(os.environ.get("LOCALAPPDATA", _home() / "AppData" / "Local")) / "Programs"
    pf = Path(os.environ.get("ProgramFiles", "C:/Program Files"))
    mac = Path("/Applications")
    out = []
    for base, name in ((local, "Microsoft VS Code"), (pf, "Microsoft VS Code"), (local, "cursor"), (pf, "cursor")):
        d = base / name
        try:
            if d.is_dir():
                out += [p for p in [d / "resources" / "app" / "package.json",
                                    *d.glob("*/resources/app/package.json")] if p.is_file()]
        except OSError:
            continue
    for p in (mac / "Visual Studio Code.app", mac / "Cursor.app"):
        out.append(p / "Contents" / "Resources" / "app" / "package.json")
    for base in (_home() / ".docker" / "cli-plugins", pf / "Docker" / "cli-plugins",
                 pf / "Docker" / "Docker" / "resources" / "cli-plugins"):
        for n in ("docker-mcp", "docker-sandbox"):
            out += [base / n, base / f"{n}.exe"]
    ok = []
    for p in out:
        try:
            if p.is_file():
                ok.append(p)
        except OSError:
            continue
    return ok


def app_id(p: Path) -> str:
    s = str(p).replace("\\", "/").lower()
    if "docker" in p.name.lower():
        return p.stem.lower()
    return "cursor" if "/cursor" in s else "vscode"


def project_roots(conf: dict = None) -> List[Path]:
    """사용자가 등록한 작업 폴더. 여기 안의 .claude/.cursor 도 검사한다."""
    conf = conf or {}
    out = []
    for s in (conf.get("project_roots") or []):
        try:
            p = Path(s).expanduser()
            if p.is_dir():
                out.append(p)
        except (OSError, ValueError):
            continue
    cwd = Path.cwd()
    if (cwd / ".claude").is_dir() or (cwd / "CLAUDE.md").is_file():
        out.append(cwd)
    uniq, seen = [], set()
    for p in out:
        try:
            k = p.resolve()
        except OSError:
            continue
        if k not in seen:
            seen.add(k)
            uniq.append(p)
    return uniq


def _nested_agent_dirs(root: Path) -> List[Path]:
    """작업 폴더 안의 .claude / .cursor 를 적당한 깊이까지 찾는다."""
    found = []
    def walk(d: Path, depth: int):
        if depth > MAX_PROJECT_DEPTH:
            return
        try:
            for child in d.iterdir():
                if not child.is_dir() or child.name in SKIP:
                    continue
                if child.name in (".claude", ".cursor", ".codex", ".gemini"):
                    found.append(child)
                elif not child.name.startswith("."):
                    walk(child, depth + 1)
        except OSError:
            return
    walk(root, 0)
    return found


# ───────── 공개 API ─────────

def enumerate_targets(conf: dict = None) -> List[Tuple[Path, str]]:
    """검사 대상 목록. (경로, 종류)"""
    conf = conf or {}
    out: List[Tuple[Path, str]] = []
    seen = set()

    def add(p: Path, kind: str):
        try:
            r = p.resolve()
        except OSError:
            return
        if r in seen:
            return
        seen.add(r)
        out.append((p, kind))

    roots = agent_homes()
    projects = project_roots(conf)
    for pr in projects:
        roots += _nested_agent_dirs(pr)

    # 스킬 (폴더 하나 = 스킬 하나)
    for base in skill_parents(roots):
        try:
            for child in sorted(base.iterdir()):
                if child.is_dir():
                    add(child, "skill")
        except OSError:
            pass

    # 에이전트 · 커맨드 · 규칙 (파일 하나 = 항목 하나)
    for r in roots:
        items: list = []
        _md_items(r, "agents", "agent", items)
        _md_items(r, "commands", "command", items)
        _md_items(r, "output-styles", "출력 스타일", items)
        _md_items(r, "rules", "규칙", items)         # .cursor/rules/*.mdc
        _md_items(r, "prompts", "프롬프트", items)
        for p, k in items:
            add(p, k)
        h = r / "hooks"
        if h.is_dir():
            add(h, "hook")

    # 플러그인
    for base in plugin_dirs():
        try:
            for pj in base.rglob(".claude-plugin/plugin.json"):
                add(pj.parent.parent, "plugin")
        except OSError:
            pass

    # 설정 파일
    for f in config_files(projects):
        add(f, "mcp-config")

    # IDE 확장
    for base in extension_dirs():
        try:
            for child in sorted(base.iterdir()):
                if child.is_dir():
                    add(child, "extension")
        except OSError:
            pass

    for p in app_targets():
        add(p, "app")
    return out


def watch_roots(conf: dict = None) -> List[Path]:
    """실시간 감시 대상. AI 확장 경로로만 한정한다."""
    conf = conf or {}
    roots: List[Path] = []
    homes = agent_homes()
    projects = project_roots(conf)
    for pr in projects:
        homes += _nested_agent_dirs(pr)

    roots += skill_parents(homes)
    roots += plugin_dirs()
    roots += extension_dirs()
    for r in homes:
        for sub in ("agents", "commands", "output-styles", "rules", "prompts", "hooks"):
            d = r / sub
            if d.is_dir():
                roots.append(d)
    roots += config_files(projects)

    uniq, seen = [], set()
    for r in roots:
        try:
            k = r.resolve()
        except OSError:
            continue
        if k not in seen:
            seen.add(k)
            uniq.append(r)
    return uniq


# ───────── 작업 폴더 자동 찾기 ─────────

# AI 작업 폴더라는 표시
MARKERS = (".claude", ".cursor", "CLAUDE.md", "AGENTS.md", ".mcp.json", ".cursorrules")

# 흔히 작업 폴더를 두는 자리
COMMON_PARENTS = (
    "Desktop", "바탕 화면", "Documents", "문서",
    "source", "source/repos", "repos", "Projects", "projects",
    "dev", "Dev", "workspace", "git", "GitHub", "work",
    "OneDrive", "OneDrive/Desktop", "OneDrive/바탕 화면",
    "OneDrive/Documents", "OneDrive/문서",
)

# 넣으면 안 되는 자리
BAD_ROOTS = {"windows", "program files", "program files (x86)", "programdata",
             "appdata", "$recycle.bin", "system32", "downloads", "다운로드"}


def _is_work_folder(d: Path) -> bool:
    try:
        for m in MARKERS:
            if (d / m).exists():
                return True
    except OSError:
        pass
    return False


def suggest_roots(limit: int = 30) -> List[Path]:
    """등록할 만한 작업 폴더를 찾아 제안한다. 흔한 자리만 얕게 훑는다."""
    home = _home()
    found: List[Path] = []
    seen = set()

    def consider(d: Path):
        try:
            rd = d.resolve()
        except OSError:
            return
        if rd in seen or len(found) >= limit:
            return
        if any(part.lower() in BAD_ROOTS for part in rd.parts):
            return
        if _is_work_folder(d):
            seen.add(rd)
            found.append(d)

    for rel in COMMON_PARENTS:
        base = home / rel
        if not base.is_dir():
            continue
        consider(base)
        try:
            for child in sorted(base.iterdir()):
                if len(found) >= limit:
                    break
                if not child.is_dir() or child.name.startswith(".") or child.name in SKIP:
                    continue
                consider(child)
                try:
                    for g in sorted(child.iterdir()):
                        if len(found) >= limit:
                            break
                        if g.is_dir() and not g.name.startswith(".") and g.name not in SKIP:
                            consider(g)
                except OSError:
                    continue
        except OSError:
            continue
    return found


# ══════════════════════════════════════════════════════════════
# 드라이브 전체 훑기
#
# 알려진 위치(enumerate_targets)만 보면, 사용자가 아무 데나 풀어 둔
# 스킬 폴더나 받아 놓고 잊은 확장은 못 찾는다. 그래서 드라이브를
# 통째로 걸어 다니며 'AI 관련 파일 이름'을 찾는다.
#
# 속도의 핵심 — 1단계에서는 파일을 열지 않는다. 이름만 본다.
# 내용을 읽는 것은 2단계(scan_path)에서 걸린 것만 한다.
# ══════════════════════════════════════════════════════════════

# 이 안쪽은 걷지 않는다. 시스템 폴더와, 파일이 수십만 개씩 들어 있고
# AI 스킬이 들어갈 일이 없는 자리들.
SWEEP_SKIP = {
    "$recycle.bin", "system volume information", "windows", "winsxs",
    "$windows.~bt", "$windows.~ws", "recovery", "perflogs",
    "node_modules", ".git", "__pycache__", ".venv", "venv",
    "site-packages", "dist-info", ".cache", ".nuget", ".gradle",
    "obj", "bin", "temp", "tmp",
}
# Program Files 는 건너뛰지 않는다. VS Code·Cursor 가 거기 깔린다.

# 이름만 보고 "AI 관련" 이라고 판단하는 기준.
#
# 주의 — skills / agents / plugins / extensions 는 전혀 상관없는
# 프로그램도 흔히 쓰는 폴더 이름이다(krb5 plugins, ruby extensions …).
# 그래서 이 이름들은 '부모 폴더가 AI 도구의 집일 때만' 인정한다.
# 아무 데나 풀어 둔 스킬은 이 규칙이 아니라 SKILL.md 표식으로 잡는다.
AI_HOMES = {".claude", ".cursor", ".codex", ".gemini", ".windsurf", ".github",
            "claude", ".claude-plugin", ".vscode", ".vscode-insiders", ".codeium",
            "cursor", "code", "claude extensions"}

SWEEP_DIRS = {
    "skills": "skill-parent", "agents": "agent-parent", "commands": "agent-parent",
    "output-styles": "agent-parent", "rules": "agent-parent", "prompts": "agent-parent",
    "plugins": "plugin-parent", "extensions": "ext-parent",
    "claude extensions": "ext-parent",
}
# 부모를 따지지 않고 바로 인정하는 폴더 이름은 없다. 전부 AI_HOMES 안쪽이어야 한다.

SWEEP_FILES = {
    "claude.md": "프롬프트", "agents.md": "프롬프트", "skill.md": "skill-marker",
    ".cursorrules": "프롬프트", ".mcp.json": "mcp-config", "mcp.json": "mcp-config",
    ".claude.json": "mcp-config", "claude_desktop_config.json": "mcp-config",
    "mcp_config.json": "mcp-config", "copilot-instructions.md": "프롬프트",
    "hooks.json": "hook", "plugin.json": "plugin-marker",
}
SWEEP_EXT = {".skill": "skill", ".mcpb": "plugin", ".dxt": "plugin", ".vsix": "extension"}


def kind_of_path(p: Path) -> str:
    """경로 하나의 종류. 사람이 직접 고른 파일·폴더를 검사할 때 쓴다.

    훑기(sweep)와 달리 부모 폴더를 따지지 않는다 — 사람이 "이걸 봐 달라"고
    집어 준 것이므로, 위치가 어디든 일단 본다.
    """
    try:
        name = p.name.lower()
    except Exception:
        return "파일"
    if p.is_dir():
        role = SWEEP_DIRS.get(name)
        if role:
            return role.replace("-parent", "")
        if (p / "SKILL.md").is_file():
            return "skill"
        if (p / ".claude-plugin").is_dir() or (p / "plugin.json").is_file():
            return "plugin"
        return "폴더"
    k = SWEEP_FILES.get(name)
    if k:
        return "skill" if k == "skill-marker" else (
            "plugin" if k == "plugin-marker" else k)
    return SWEEP_EXT.get(p.suffix.lower(), "파일")


def drives() -> List[Path]:
    """검사할 드라이브 루트. 윈도우는 고정 디스크만."""
    if os.name != "nt":
        return [Path("/")]
    out = []
    try:
        import ctypes
        bits = ctypes.windll.kernel32.GetLogicalDrives()
        for i in range(26):
            if not (bits >> i) & 1:
                continue
            letter = f"{chr(65 + i)}:\\"
            # 3 = 고정 디스크. 네트워크·CD·USB 는 기본에서 뺀다.
            if ctypes.windll.kernel32.GetDriveTypeW(letter) == 3:
                out.append(Path(letter))
    except Exception:
        out = [Path(os.environ.get("SystemDrive", "C:") + "\\")]
    return out or [Path("C:\\")]


def drive_info() -> List[dict]:
    """고를 수 있는 드라이브와 남은 용량. 화면에서 고르게 하려고 쓴다.

    PC 한 대에 디스크가 여러 개면 전체 검사가 오래 걸린다. 어디를 볼지
    사람이 정할 수 있어야 한다.
    """
    out = []
    for d in drives():
        item = {"path": str(d), "label": str(d), "total": 0, "free": 0}
        try:
            import shutil
            u = shutil.disk_usage(str(d))
            item["total"], item["free"] = u.total, u.free
        except Exception:
            pass
        out.append(item)
    return out


def sweep(roots=None, on_progress=None, should_stop=None, skip_system=True,
          conf=None, workers=None, on_zone=None):
    """드라이브를 걸어 다니며 검사 대상을 찾는다.

    roots 를 주면 그 자리만 본다. 주지 않으면 plan.zones() 가 짠
    순서대로 — 수확률 높은 구역부터 — 드라이브 전체를 걷는다.
    구역을 나누는 것은 순서를 위한 것이고, 마지막 구역이 나머지
    전부를 담으므로 **검사 범위는 드라이브 전체 그대로다.**

    on_progress(walked, found, where) — 진척도 보고용.
    on_zone(name, why, index, total) — 구역이 바뀔 때.
    should_stop() 이 True 를 돌려주면 즉시 멈춘다.
    """
    from .plan import Walker, zones as plan_zones

    out: List[Tuple[Path, str]] = []
    seen = set()
    lock = threading.Lock()

    def add(p: Path, kind: str):
        key = str(p).lower()
        with lock:
            if key in seen:
                return
            seen.add(key)
            out.append((p, kind))

    def on_dir(cur, entries):
        """폴더 하나의 내용을 보고 검사 대상을 골라낸다."""
        parent_is_ai = cur.name.lower() in AI_HOMES
        for e in entries:
            name = e.name.lower()
            try:
                is_dir = e.is_dir(follow_symlinks=True)
            except OSError:
                continue
            if is_dir:
                role = SWEEP_DIRS.get(name)
                if role and not parent_is_ai:
                    role = None          # 상관없는 프로그램의 같은 이름 폴더
                if role == "skill-parent":
                    _sweep_children(Path(e.path), "skill", add)
                elif role == "agent-parent":
                    _sweep_md(Path(e.path), add)
                elif role == "plugin-parent":
                    _sweep_children(Path(e.path), "plugin", add)
                elif role == "ext-parent":
                    _sweep_children(Path(e.path), "extension", add)
            else:
                kind = SWEEP_FILES.get(name)
                if kind == "skill-marker":
                    add(cur, "skill")            # SKILL.md 가 있으면 그 폴더가 스킬
                elif kind == "plugin-marker":
                    if cur.name.lower() == ".claude-plugin":
                        add(cur.parent, "plugin")
                elif kind:
                    add(Path(e.path), kind)
                else:
                    ext = os.path.splitext(name)[1]
                    if ext in SWEEP_EXT:
                        add(Path(e.path), SWEEP_EXT[ext])

    walker = Walker(on_dir, should_stop=should_stop, workers=workers,
                    skip=SWEEP_SKIP if skip_system else set())

    if roots is None:
        for p in app_targets():
            add(p, "app")

    if roots is not None:
        plan = [("지정한 자리", [Path(r) for r in roots], "")]
    else:
        plan = [(z.name, z.roots, z.why) for z in plan_zones(conf)]

    for i, (name, zroots, why) in enumerate(plan, 1):
        if should_stop and should_stop():
            break
        if on_zone:
            on_zone(name, why, i, len(plan))
        walker.run(zroots, on_progress=(
            lambda walked, where: on_progress(walked, len(out), where)
        ) if on_progress else None)

    if on_progress:
        on_progress(walker.walked, len(out), "")
    sweep.last_note = walker.probe_note
    sweep.last_workers = walker.chosen_workers
    return out


sweep.last_note = ""
sweep.last_workers = 0


def scan_many(items, allow=None, should_stop=None, on_one=None, workers=None,
              incremental=False, on_reuse=None, on_skip=None):
    """검사 대상 여러 개를 동시에 읽는다.

    파일을 읽는 동안은 디스크를 기다리므로 스레드가 효과가 있다.
    순서는 섞이지만 결과는 같다.

    incremental=True 면 지난번 이후 바뀌지 않은 대상은 저장된 결과를
    그대로 쓴다. 빠르지만 mtime 위조에 약하다 — cache.py 의 설명 참고.

    사람이 허용해 둔 것은 내용이 그대로면 건너뛴다 — store.py 의 '허용' 참고.
    """
    from concurrent.futures import ThreadPoolExecutor
    from .engine import scan_path
    from . import cache as _cache

    items = list(items)
    if not items:
        return [], {"scanned": 0, "reused": 0, "skipped": 0, "reuse_items": []}
    from . import store as _store
    allow_list = _store.load_allowed()
    skipped = []

    prev = _cache.load() if incremental else {}
    fps = {}
    reused = []
    if incremental:
        items, reuse, fps = _cache.split(items, prev)
        for path, kind, hit in reuse:
            reused.append((path, kind, hit))
            if on_reuse:
                on_reuse(path, kind, hit)

    n = workers or min(16, max(4, (os.cpu_count() or 2) * 4))
    out = []
    done = [0]
    lock = threading.Lock()
    total = len(items)

    def work(pair):
        path, kind = pair
        if should_stop and should_stop():
            return None
        try:
            how, row = _store.allowed(path, allow_list) if allow_list else ("", {})
            res = None if how == "skip" else scan_path(path, kind, allow or {})
            if how == "skip" or (how == "recheck" and _store.still_allowed(res, row)):
                with lock:
                    done[0] += 1
                    skipped.append((path, kind))
                    if on_skip:
                        on_skip(path, kind, row, done[0], total)
                return None
            if how == "changed":
                res.note("전에 허용했지만 그 뒤 내용이 바뀌어 다시 검사했습니다.")
            elif how == "recheck":
                res.note("전에 허용했지만 그 뒤 악성으로 확정돼 다시 알립니다.")
        except Exception:
            return None
        with lock:
            done[0] += 1
            out.append(res)
            if on_one:
                on_one(res, done[0], total)
        return res

    with ThreadPoolExecutor(max_workers=n) as ex:
        list(ex.map(work, items))
    results = [r for r in out if r is not None]

    # 이번에 실제로 읽은 것만 캐시를 갱신한다.
    if incremental or fps:
        merged = dict(prev)
        for r in results:
            key = str(r.target)
            fp = fps.get(key) or _cache.quick_fp(r.target)
            if fp:
                merged[key] = dict(_cache.summarize(r), qfp=fp)
        _cache.save(merged)

    return results, {"scanned": len(results), "reused": len(reused), "skipped": len(skipped),
                     "reuse_items": reused}


def _sweep_children(base: Path, kind: str, add):
    try:
        for c in os.scandir(base):
            if c.is_dir(follow_symlinks=False) and not c.name.startswith("."):
                add(Path(c.path), kind)
    except (OSError, PermissionError):
        pass


def _sweep_md(base: Path, add):
    kind = {"agents": "agent", "commands": "command", "output-styles": "출력 스타일",
            "rules": "규칙", "prompts": "프롬프트"}.get(base.name.lower(), "프롬프트")
    try:
        for c in os.scandir(base):
            if c.is_file() and os.path.splitext(c.name)[1].lower() in (
                    ".md", ".mdc", ".markdown", ".txt", ".toml"):
                add(Path(c.path), kind)
    except (OSError, PermissionError):
        pass
