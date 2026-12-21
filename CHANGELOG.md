# Changelog

Versions follow MAJOR.MINOR.PATCH.
MAJOR when a scan result means something different than before.
MINOR when a feature is added. PATCH for fixes to what is already there.

The threat list has its own version (`YYYY.MM.DD.n`) and refreshes on its own.
It is not listed here.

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
