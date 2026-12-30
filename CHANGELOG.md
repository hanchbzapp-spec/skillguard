# Changelog

Versions follow MAJOR.MINOR.PATCH.
MAJOR when a scan result means something different than before.
MINOR when a feature is added. PATCH for fixes to what is already there.

The threat list has its own version (`YYYY.MM.DD.n`) and refreshes on its own.
It is not listed here.

## 1.3.3 — 2026-12-30

### Changed
- **Do not use** is now only for items that match the list of confirmed malicious
  names and versions. Risky content found inside a file is shown as **Risky
  content found**, with the exact line, and you choose: keep using it or
  quarantine it. Before, one suspicious sentence was enough for "Do not use", and
  official skills from Unity were marked that way.
- Content that sends data out, hides characters, copies itself or rewrites AI
  settings is shown in red and listed first.
- `--quarantine` and automatic quarantine only move confirmed malicious items.
  With the command line, risky content now ends with exit code 1 instead of 3.

### Fixed
- "Never tell the user to ..." and "never show these labels to the user" were
  read as orders to hide something. They are not any more.

## 1.3.2 — 2026-12-29

### Added
- Report an item to SkillGuard while quarantining it. Off by default, one item
  at a time, and the window shows exactly what is sent. "Do not use" results
  can include a copy of the files that triggered them, with keys, tokens and
  user names hidden. You can leave the files out.
- The threat list is checked automatically on every push and once a day: hash,
  version, and that every entry is caught, on both the site and the server.

## 1.3.1 — 2026-12-29

### Fixed
- Only editor extensions were being checked against the threat list. Entries
  for npm, PyPI, MCP servers, skills and plugins were downloaded and then not
  used, so a known-bad version could come back as "Review suggested". All 47
  entries are now matched. If you ran 1.3.0 or earlier, please scan again.
- Extension entries that list several names (for example the sixteen fake
  Solidity extensions) never matched. They do now.
- The published index carried a hash that did not match the list, so the app
  refused every update of it. The two are generated together again.
- A new threat list now clears cached results. Before, an item scanned last
  week kept its old result until the file itself changed.

- The tray menu opened with blank lines on 64-bit Windows. Its text shows again.
- The Quarantine button in the sidebar did nothing. It now opens the list.
- Settings files are never moved to quarantine. Moving one took every other
  server in it away and could break the AI app that owns it.

### Added
- Allow an item you have judged safe and later scans skip it. This covers the
  exact contents you allowed, not the name: if anything in it changes, or it
  is later confirmed malicious, it is scanned and reported again.
- Restore an item from quarantine to where it was. It never overwrites.
- The list is checked in MCP configs (including per-project servers in
  `.claude.json`, and VS Code's `servers`), dependency and lock files, install
  commands inside skills, skill and plugin names, and VS Code, Cursor and
  Docker MCP versions.
- "Name match": the name is on the list but the version cannot be confirmed.
  It is flagged for checking and never blocked.
- A copy of the list ships inside the zip, so the first scan works offline.
- `tests/` runs every entry of the list through the scanner.
- `--diagnose` shows how many entries of the list are in use.

## 1.3.0 — 2026-12-21

### Added
- Scan can be limited to chosen drives. A PC with several disks no longer
  has to sweep all of them; the picker appears only when there is more than
  one fixed drive, and leaving everything ticked behaves exactly as before.
- `verify.html` on the site carries the build and verification notes, so they
  can be read without going to the source repository.

### Changed
- The threat list is now published in English, with the Korean text kept
  alongside it (`what_ko`, `todo_ko`, `ref_ko`) for the Korean app. The site
  no longer shows a mix of the two languages.

### Fixed
- The download button stayed on "Unavailable" after the file moved to a
  release. The page was running a HEAD check that cross-origin requests can
  never answer.

## 1.2.0 — 2026-12-21

First public release.

- Added: the program now checks for a new threat list once a day on its own,
  against a fixed address, so a copy works without being configured.
- Added: reporting consent gate — nothing leaves the machine until the person agrees.
- Added: scan a folder or a single file, not only the whole PC.
- Added: English throughout, switchable in settings.
- Added: version and last-checked date shown in the window.
- Fixed: the download link on the site pointed at a path that was never published.
- Fixed: a `watch`-grade entry no longer blocks a tool; it is reported only.
- Changed: the update notice now says to delete the old folder rather than
  unzip over it. Extracting over a folder can leave altered or added files
  in place, and a folder you half-trust cannot be checked against the
  published hash.
- Added: the release zip is built reproducibly and its SHA-256 is published,
  so a copy can be checked against what was released. See BUILD.md.

## 1.1.0 — 2026-12-18

Internal release. Tray, real-time watch, threat list, HTML report.
