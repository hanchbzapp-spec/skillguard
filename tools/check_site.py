# -*- coding: utf-8 -*-
"""실제로 배포된 위험 목록을 PC 가 받아들일 수 있는지 확인한다.

사이트와 집계 서버 두 곳에서 index.json 과 feed.json 을 받아
해시와 버전이 서로 맞는지, 저장소에 있는 것과 같은지 본다.
어긋나면 1 로 끝난다.

    python tools/check_site.py             지금 확인
    python tools/check_site.py --wait 900  반영될 때까지 최대 15분 기다리며 확인
"""
import argparse
import hashlib
import json
import sys
import time
import urllib.request
from pathlib import Path

BASES = ("https://skillguard.hanch.tech", "https://skillguard.hallyu.workers.dev")
INDEX = Path(__file__).resolve().parent.parent / "docs" / "data" / "index.json"


def get(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "SkillGuard-check", "Cache-Control": "no-cache"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.read()


def problem(base: str, want: dict) -> str:
    """문제가 없으면 빈 글."""
    try:
        idx, raw = json.loads(get(base + "/data/index.json")), get(base + "/data/feed.json")
        feed = json.loads(raw)
    except Exception as exc:
        return f"받지 못함 ({exc.__class__.__name__}: {exc})"
    if hashlib.sha256(raw).hexdigest() != idx.get("feed_sha256"):
        return f"해시가 다름 — 모든 PC 가 이 목록을 거부합니다 (index {idx.get('feed_version')} / feed {feed.get('feed_version')})"
    if idx.get("feed_version") != feed.get("feed_version"):
        return f"버전이 다름 (index {idx.get('feed_version')} / feed {feed.get('feed_version')})"
    if idx.get("feed_version") != want["feed_version"]:
        return f"아직 예전 목록 ({idx.get('feed_version')}, 저장소는 {want['feed_version']})"
    return ""


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--wait", type=int, default=0)
    end = time.time() + ap.parse_args().wait
    want = json.loads(INDEX.read_text("utf-8"))
    while True:
        bad = {b: problem(b, want) for b in BASES}
        if not any(bad.values()) or time.time() >= end:
            break
        time.sleep(30)
    for b, why in bad.items():
        print(("실패  " if why else "정상  ") + b + ("  " + why if why else f"  {want['feed_version']}"))
    return 1 if any(bad.values()) else 0


if __name__ == "__main__":
    sys.exit(main())
