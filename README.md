# SkillGuard

Scans the files your AI assistant reads — skills, agents, plugins, MCP configs —
for hidden instructions and credential-stealing code.

Windows. No installer. Unzip and run.

## Why

Skills, agent definitions, plugins and MCP configs are plain text files that an
assistant reads and acts on. That makes them an execution path. Three published
incidents, all delivered through an update to something already trusted:

- **postmark-mcp** (Sep 2025) — a working mail MCP began BCC-ing every message
  to an attacker. It kept doing its job, so nobody noticed.
- **Shai-Hulud** (2025) — an npm install script harvested developer credentials,
  then used them to republish itself into more packages.
- **Marketplace impostors** (Oct 2026) — look-alike IDE extensions added an
  attacker's SSH key and opened a reverse tunnel. Uninstalling left the backdoor.

## What it does

- Finds skills, agents, plugins and MCP configs on the machine and scans them
- Catches zero-width and variation-selector Unicode, bidirectional overrides,
  and timestamps faked to look old
- Watches the tray and rescans files as they change
- Explains which line is the problem and what to do — not just "risky"
- Matches against a list of confirmed-compromised packages, refreshed daily

## Install

Download the zip, unzip it, double-click `SkillGuard.cmd`. Python is bundled.

Point it at a threat-data source once:

```sh
skillguard --feed-url https://skillguard.hanch.tech
```

## It does not update itself

Every incident above arrived through an automatic update. So:

- **Threat data** is fetched daily and verified by SHA-256 before it is applied.
- **The program** is never downloaded automatically. A new version is announced;
  you decide.

## Privacy

Nothing leaves the machine by default except the daily update check, which
carries the program version and threat-data version. An anonymous install id is
included so the maintainers can count running installs; it is hashed server-side
with a monthly-rotating salt and the original is never stored.

Turn either off:

```jsonc
// %USERPROFILE%\.skillguard\config.json
{ "telemetry": false,      // send nothing at all
  "telemetry_id": false }  // send the version, but not the install id
```

Scan results stay local unless you choose to report one. When you quarantine an
item, the window offers **Report it to SkillGuard**. It is off by default, covers
only that item, and shows exactly what is sent before anything leaves:

- the scan record: name, type, version, verdict, matched rules, content hash
- for **Do not use** results and critical findings, a copy of the text files that triggered it, with
  keys, tokens and user names hidden automatically. You can leave these out.

Automatic hiding can miss something, so check the preview. Full paths and files
that did not trigger a rule are never sent. File copies are deleted after 90
days and records after 400. Reports are reviewed by a person before anything is
added to the threat list. With `"telemetry": false` the option is not shown.

## Severity

| Grade | Meaning | Verdict |
|---|---|---|
| Critical / High | Confirmed malicious | **Do not use** |
| Medium | Confirmed, limited impact | Check before using |
| **Watch** | Reported but unconfirmed | Flagged, **never blocked** |

These grades are for the published threat list. What the scanner finds by reading
a file, such as an instruction to hide something from you, is a clue and not
proof. It is shown as **Risky content found** with the exact line, and you decide:
keep using it, or quarantine it. A name is never a reason to trust a file.

Unconfirmed issues never block a tool. A false positive that blocks a legitimate
package across a team is worse than a late warning.

## Layout

```
skillguard/     the scanner and its UI
site/           the public website (static)
counter/        optional Cloudflare Worker: serves threat data, counts installs
```

## Languages

The app follows the OS language — Korean and English. Threat data is English.

## License

MIT — see [LICENSE](LICENSE).
