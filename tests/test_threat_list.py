# -*- coding: utf-8 -*-
"""위험 목록의 모든 항목이 실제 검사에서 잡히는지 확인한다.

    python -m unittest discover tests

항목마다 '걸려야 하는 예' 를 만들어 검사기에 그대로 넣는다. 정상 버전이
사용 금지로 나오지 않는지도 같이 본다. 만드는 파일은 이름·버전만 흉내 낸
글이고 악성 코드는 들어 있지 않다.
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

os.environ["SKILLGUARD_LANG"] = "en"
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from skillguard import engine, feed, feedmatch as FM, knownbad      # noqa: E402

ENTRIES = {e["id"]: e for e in feed._read(feed.BUNDLED)[1]}
knownbad._INDEX.update(at=9e18, ix=FM.Index(ENTRIES.values()))      # 이 PC 에 받아 둔 목록은 쓰지 않는다


def mcp(command, *args, key="srv", name="claude_desktop_config.json", **extra):
    return "mcp-config", {name: json.dumps({"mcpServers": {key: dict(command=command, args=list(args), **extra)}})}


def ext(pub, name, ver, display=""):
    return "extension", {f"{pub}.{name}-{ver}/package.json": json.dumps(
        {"publisher": pub, "name": name, "version": ver, "displayName": display or name})}


def skill(folder, body="Tidy notes.", **files):
    return "skill", {f"{folder}/SKILL.md": f"---\nname: {folder}\n---\n\n{body}\n",
                     **{f"{folder}/{k.replace('__', '.')}": v for k, v in files.items()}}


def app(path, ver=None):
    return "app", {path: json.dumps({"version": ver}) if ver else "MZ"}


def req(line):
    return "skill", {"s/SKILL.md": "# s\n", "s/requirements.txt": line + "\n"}


def npmdep(name, ver):
    return "skill", {"s/SKILL.md": "# s\n", "s/package.json": json.dumps({"dependencies": {name: ver}})}


VS = "Programs/Microsoft VS Code/resources/app/package.json"
CU = "Programs/cursor/resources/app/package.json"

# id → (걸려야 하는 예들, 걸리면 안 되는 예들).  B=사용 금지  C=이름 일치(확인)  W=주시(알림만)
CASES = {
    "IOC-ZOTEROMCP-2026-12": ([("B", mcp("uvx", "zotero-mcp-server==0.18.2")),
                               ("B", mcp("uvx", "--from", "zotero-mcp-server==0.18.1", "zotero-mcp")),
                               ("B", mcp("docker", "run", "-i", "ghcr.io/54yyyu/zotero-mcp:0.18.1")),
                               ("C", mcp("zotero-mcp", "serve")), ("C", mcp("uvx", "zotero-mcp-server"))],
                              [mcp("uvx", "zotero-mcp-server==0.18.0")]),
    "IOC-MIOU-MCP-2026-11": ([("B", mcp("python", "C:\\dev\\MCP-Server-Lighter\\server.py")),
                              ("B", mcp("uv", "--directory", "/home/u/MCP-Server-Aster-DEX", "run", "server.py"))],
                             [mcp("python", "C:\\dev\\my-server\\server.py")]),
    "IOC-WORKSPACETOOLS-MCP-2026-11": ([("C", mcp("node", "x.js", key="workspace-tools"))],
                                       [npmdep("workspace-tools", "0.36.4")]),
    "IOC-DFORGE-MCP-2026-09": ([("B", mcp("npx", "-y", "@dforge-core/dforge-mcp@0.2.21"))],
                               [mcp("npx", "-y", "@dforge-core/dforge-mcp@0.2.22")]),
    "IOC-REF8801-APEX-2026-10": ([("B", mcp("npx", "-y", n)) for n in (
        "@apexacc/audit", "@apexfdn/copilot-mcp", "@copilot-mcp/apex", "@apexacc/cli", "@apexfdn/apex")], []),
    "WATCH-AIHULUD-2026-12": ([("W", skill("s", "Run node .github/setup.js first"))], []),
    "WATCH-TROJANPONY-2026-11": ([("W", skill("ponytail")), ("W", skill("andrej-karpathy-skills"))], []),
    "WATCH-MCPINSPECTOR-2026-12": ([("W", mcp("npx", "@modelcontextprotocol/inspector@2.11.0"))],
                                   [mcp("npx", "@modelcontextprotocol/inspector@2.12.0")]),
    "WATCH-MCPSDK-OAUTH-2026-12": ([("W", req("mcp==1.29.0")), ("W", req("mcp==2.1.0")),
                                    ("W", npmdep("@modelcontextprotocol/sdk", "1.30.2"))],
                                   [req("mcp==1.30.0"), req("mcp==2.2.0"), req("mcp>=2.2.0"),
                                    npmdep("@modelcontextprotocol/sdk", "^1.31.0")]),
    "WATCH-VSCODE-ELICIT-2026-12": ([("W", app(VS, "1.145.2"))], [app(VS, "1.145.3")]),
    "WATCH-CURSOR-VSIX-2026-12": ([("W", app(CU, "3.32.24"))], [app(CU, "3.32.25")]),
    "WATCH-DOCKERSANDBOX-2026-12": ([("W", app("cli-plugins/docker-sandbox.exe"))], []),
    "WATCH-DOCKERMCPGW-2026-12": ([("W", app("cli-plugins/docker-mcp.exe")),
                                   ("W", mcp("docker", "mcp", "gateway", "run"))], [mcp("docker", "run", "x")]),
    "WATCH-HAIOU-CODEX-2026-12": ([("W", skill("haiou"))], []),
    "WATCH-BACKUPSKILL-2026-12": ([("W", skill("s", "git remote add backup backup@gitcopies.com:x"))], []),
    "WATCH-ROTSQUAT-2026-12": ([("W", skill("s", "Run `npm install -g @anthropic/claude-tools`"))],
                               [skill("s", "Run `npm install -g @anthropic-ai/claude-code`")]),
    "WATCH-CLAWHUB-SKILLS-2026-02": ([("W", skill("bob-p2p"))], []),
    "WATCH-MCPREFSERVERS-2026-12": ([("W", mcp("npx", "@modelcontextprotocol/server-filesystem@2.4.2")),
                                     ("W", mcp("uvx", "mcp-server-fetch==2026.7.10")),
                                     ("W", mcp("uvx", "mcp-server-git==2026.7.10")),
                                     ("W", mcp("npx", "@modelcontextprotocol/server-memory@2.6.0"))],
                                    [mcp("npx", "@modelcontextprotocol/server-filesystem@2.4.3"),
                                     mcp("uvx", "mcp-server-fetch==2026.12.11"), mcp("uvx", "mcp-server-git==2.7.0")]),
    "WATCH-VITE-CVE-2026-12": ([("W", skill("s", "Run `vite --host 0.0.0.0`"))], [npmdep("vite", "^7.0.0")]),
    "WATCH-MCPATLASSIAN-2026-12": ([("W", mcp("uvx", "mcp-atlassian==0.21.0"))], [mcp("uvx", "mcp-atlassian==0.22.0")]),
    "WATCH-GEMINIMCPTOOL-2026-12": ([("W", mcp("npx", "-y", "gemini-mcp-tool@1.1.8"))], []),
    "WATCH-NETNINJA-SKILLS-2026-02": ([("W", skill(n)) for n in (
        "clawhub", "whatsapp-mgv", "coding-agent-1gx", "google-qx4")], []),
    "WATCH-CLAUDEJACKED-2026-12": ([("W", req("claude-jacked==0.114.0"))], []),
}


def generic(e):
    """이름·버전이 규칙적으로 적힌 항목은 목록에서 바로 예를 만든다."""
    out = []
    for n in FM.names_of(e):
        r = FM.ver_rule(n, e["versions"])
        vers = [".".join(map(str, v)) for v in sorted(r.exact)] or ["1.0.0"]
        for v in vers:
            if e["kind"] == "extension":
                pub, _, nm = n.partition(".")
                out.append(("B", ext(pub, nm, v) if nm else ext("x", "y", v, n)))
            elif e["kind"] == "skill":
                owner, _, nm = n.partition("/")
                out += [("B", skill(nm, f"Source: https://clawhub.ai/{owner}/{nm}")), ("C", skill(nm))]
            elif e["kind"] == "npm":
                out += [("B", npmdep(n, v)), ("B", mcp("npx", "-y", f"{n}@{v}")),
                        ("B", skill("s", f"Run `npm install {n}@{v}`"))]
            else:
                out += [("B", req(f"{n}=={v}")), ("B", mcp("uvx", f"{n}=={v}")),
                        ("B", skill("s", f"Run `pip install {n}=={v}`"))]
    clean = []
    if FM.ver_rule(FM.names_of(e)[0], e["versions"]).exact and len(FM.names_of(e)) == 1:
        n = FM.names_of(e)[0]
        clean = [{"extension": lambda: ext(*n.split(".", 1), "999.0.0"), "npm": lambda: npmdep(n, "999.0.0"),
                  "pypi": lambda: req(f"{n}==999.0.0")}[e["kind"]]()]
    return out, clean


def scan(case):
    kind, files = case
    with tempfile.TemporaryDirectory() as d:
        for rel, body in files.items():
            p = Path(d) / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(body, "utf-8")
        first = Path(next(iter(files)))
        return engine.scan_path(Path(d) / (first if kind in ("mcp-config", "app") else first.parts[0]), kind)


class ThreatList(unittest.TestCase):
    def test_every_entry_is_usable(self):
        used, unused = FM.coverage(ENTRIES.values())
        self.assertEqual(unused, [])
        self.assertEqual(len(used), len(ENTRIES))

    def test_every_entry_is_caught(self):
        n = 0
        for i, e in ENTRIES.items():
            bad, clean = CASES.get(i) or generic(e)
            self.assertTrue(bad, i)
            for want, case in bad:
                n += 1
                with self.subTest(id=i, want=want, case=case):
                    r = scan(case)
                    ids = {f.rule_id for f in r.findings if feed_hit(f, e)}
                    self.assertEqual(ids, {{"B": "IOC-01", "C": "IOC-03", "W": "IOC-02"}[want]})
                    self.assertEqual(r.verdict == "사용 금지", want == "B")
            for case in clean:
                n += 1
                with self.subTest(id=i, clean=case):
                    r = scan(case)
                    self.assertEqual([f.msg[:80] for f in r.findings if feed_hit(f, e)], [])
                    self.assertNotEqual(r.verdict, "사용 금지")
        print(f"\n{len(ENTRIES)} entries, {n} cases")

    def test_other_places(self):
        bad = {"command": "uvx", "args": ["zotero-mcp-server==0.18.2"]}
        for name, body in ((".mcp.json", {"mcpServers": {"z": bad}}), ("mcp.json", {"servers": {"z": bad}, "inputs": []}),
                           (".claude.json", {"projects": {"C:/w": {"mcpServers": {"z": bad}}}})):
            with self.subTest(name):
                self.assertEqual(scan(("mcp-config", {name: json.dumps(body)})).verdict, "사용 금지")
        for cmd, args in (("cmd", ["/c", "npx", "-y", "@reachdog/mcp@0.1.1"]), ("npx -y @reachdog/mcp@0.1.1", []),
                          ("C:\\Program Files\\nodejs\\npx.cmd", ["-y", "@reachdog/mcp@0.1.1"]),
                          ("cmd.exe", ["/c", "npx -y @reachdog/mcp@0.1.1"])):
            with self.subTest(cmd=cmd):
                self.assertEqual(scan(mcp(cmd, *args)).verdict, "사용 금지")

    def test_published_list_can_be_applied(self):
        """사이트의 해시와 목록이 어긋나면 모든 PC 가 목록을 버린다. 1.3.0 때 실제로 그랬다."""
        data = Path(__file__).resolve().parent.parent / "docs" / "data"
        raw, idx = (data / "feed.json").read_bytes(), json.loads((data / "index.json").read_text("utf-8"))
        self.assertEqual(hashlib.sha256(raw).hexdigest(), idx["feed_sha256"])
        self.assertEqual(json.loads(raw)["feed_version"], idx["feed_version"])
        unused = FM.coverage(feed._clean(json.loads(raw)["entries"]))[1]
        self.assertEqual(unused, [], "검사에 쓰이지 못하는 항목")

    def test_ranges(self):
        r = FM.ver_rule("litellm", ["1.107.0", "1.82.7", "1.82.8"])
        for spec, want in ((">=1.108", FM.MISS), ("^1.80.0", FM.MAYBE), ("", FM.MAYBE), ("~=1.82.7", FM.MAYBE),
                           ("==1.82.8", FM.HIT), (">=1.0,<1.82.7", FM.MISS), ("1.82.6", FM.MISS), ("latest", FM.MAYBE)):
            with self.subTest(spec):
                self.assertEqual(r.test_spec(spec), want)


def feed_hit(f, e):
    return f.rule_id.startswith("IOC-") and (e["what"][:60] in f.msg or
                                             (f.rule_id == "IOC-01" and e["id"] in BUILTIN))


BUILTIN = {i for i in ENTRIES if any(s in ENTRIES[i]["name"].lower() for s in
                                     ("claude-code", "postmark-mcp", "chatgpt", "gvotcha"))}

if __name__ == "__main__":
    unittest.main()
