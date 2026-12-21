# -*- coding: utf-8 -*-
"""후보(_candidates.json)를 배포 목록(feed.json)으로 옮긴다.

수집 작업은 후보만 쌓는다. 차단을 일으키는 등급은 사람이 한 번 보고
이 스크립트로 올린다. watch 는 아무도 차단하지 않으므로 수집 작업이
직접 올린다 — 여기서는 남은 것만 다룬다.

    python tools/promote.py --list                 올릴 수 있는 후보를 본다
    python tools/promote.py --all                  확정 등급을 전부 올린다
    python tools/promote.py --id A --id B          고른 것만 올린다
    python tools/promote.py --drop X               후보에서 뺀다 (잘못 수집된 것)

올린 뒤 build_index.py 가 자동으로 돌아 index.json 이 맞춰진다.
git push 는 하지 않는다 — 올린 내용을 눈으로 본 뒤 직접 한다.
"""
import argparse
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent
FEED = HERE / "docs" / "data" / "feed.json"
CAND = HERE / "docs" / "data" / "_candidates.json"
BLOCKING = {"critical", "high", "medium"}


def load(p: Path) -> dict:
    if not p.is_file():
        return {"entries": []}
    return json.loads(p.read_text("utf-8"))


def save(p: Path, d: dict):
    p.write_text(json.dumps(d, ensure_ascii=False, indent=1), "utf-8")


def key(e: dict) -> str:
    """같은 항목인지 보는 값. id 가 있으면 그걸, 없으면 이름."""
    return str(e.get("id") or e.get("name") or "").strip().lower()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--list", action="store_true")
    ap.add_argument("--all", action="store_true")
    ap.add_argument("--id", action="append", default=[])
    ap.add_argument("--drop", action="append", default=[])
    a = ap.parse_args()

    feed, cand = load(FEED), load(CAND)
    have = {key(e) for e in feed.get("entries", [])}
    pending = [e for e in cand.get("entries", [])
               if key(e) not in have and e.get("severity") in BLOCKING]

    if a.list or not (a.all or a.id or a.drop):
        print(f"올릴 수 있는 후보 {len(pending)}건 (배포 중 {len(feed.get('entries', []))}건)\n")
        for e in pending:
            print(f"  [{e.get('severity','?'):8}] {e.get('id','')}")
            print(f"             {e.get('name','')[:70]}")
            print(f"             {e.get('what','')[:70]}")
            print(f"             출처: {e.get('ref','')[:60]}\n")
        if not pending:
            print("  없습니다.")
        return

    if a.drop:
        want = {s.strip().lower() for s in a.drop}
        before = len(cand["entries"])
        cand["entries"] = [e for e in cand["entries"] if key(e) not in want]
        save(CAND, cand)
        print(f"후보에서 {before - len(cand['entries'])}건 뺐습니다.")
        return

    picked = pending if a.all else [e for e in pending
                                    if key(e) in {s.strip().lower() for s in a.id}]
    if not picked:
        print("올릴 것이 없습니다. --list 로 확인하세요.")
        return

    feed.setdefault("entries", []).extend(picked)
    save(FEED, feed)
    print(f"{len(picked)}건 올렸습니다. 배포 목록 {len(feed['entries'])}건.")
    for e in picked:
        print(f"  [{e.get('severity')}] {e.get('name','')[:60]}")

    r = subprocess.run([sys.executable, str(HERE / "docs" / "build_index.py")],
                       capture_output=True, text=True)
    print(r.stdout.strip() or r.stderr.strip())
    print("\n확인한 뒤 push_github.bat 를 돌리세요.")


if __name__ == "__main__":
    main()
