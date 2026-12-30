# -*- coding: utf-8 -*-
"""feed.json 을 읽어 index.json 을 다시 만든다.

클라이언트는 index.json 을 먼저 받아 해시를 확인한 뒤에만 feed.json 을
반영한다. 그래서 feed.json 을 고쳤으면 반드시 이걸 돌려야 한다.
publish_site.ps1 이 push 전에 자동으로 부른다.
"""
import hashlib
import json
import time
from pathlib import Path

HERE = Path(__file__).parent

APP_VERSION = "1.3.3"          # 프로그램 새 버전을 올릴 때 여기만 고친다

# 받기 주소. GitHub Releases 의 'latest' 는 새 릴리스를 올리면 자동으로 따라간다.
# 홈페이지의 받기 버튼과 클라이언트 안내가 이 값을 쓴다.
# 파일명에 버전이 들어가므로 URL 을 손으로 쓰면 다음 릴리즈 때 404 가 난다.
# 그래서 APP_VERSION 하나에 묶어 둔다.
APP_FILE = f"SkillGuard-Portable-{APP_VERSION}.zip"
APP_URL = ("https://github.com/hanchbzapp-spec/skillguard"
           f"/releases/latest/download/{APP_FILE}")

feed_path = HERE / "data" / "feed.json"
raw = feed_path.read_bytes()
feed = json.loads(raw.decode("utf-8"))

# 버전은 날짜 + 그날 몇 번째인지
today = time.strftime("%Y.%m.%d")
old = ""
idx_path = HERE / "data" / "index.json"
if idx_path.is_file():
    try:
        old = json.loads(idx_path.read_text("utf-8")).get("feed_version", "")
    except Exception:
        old = ""
seq = int(old.rsplit(".", 1)[1]) + 1 if old.startswith(today) else 1
feed["feed_version"] = f"{today}.{seq}"
feed["published"] = time.strftime("%Y-%m-%d %H:%M")

raw = json.dumps(feed, ensure_ascii=False, indent=1).encode("utf-8")
feed_path.write_bytes(raw)

idx = {
    "feed_version": feed["feed_version"],
    "published": feed["published"],
    "count": len(feed.get("entries", [])),
    "feed_sha256": hashlib.sha256(raw).hexdigest(),
    "app_version": APP_VERSION,
    "app_url": APP_URL,
}
# write_text 는 윈도우에서 줄바꿈을 바꾼다. 해시가 어긋나지 않게 바이트로 쓴다
idx_path.write_bytes(json.dumps(idx, ensure_ascii=False, indent=1).encode("utf-8"))

# 배포본에 들어가는 목록도 같은 것으로 맞춘다
import sys
sys.path.insert(0, str(HERE.parent))
from skillguard import feed as _feed                      # noqa: E402
_feed.BUNDLED.write_bytes(json.dumps(
    {"feed_version": feed["feed_version"], "entries": _feed._clean(feed["entries"])},
    ensure_ascii=False, indent=1).encode("utf-8"))

# 쓴 것을 다시 읽어 확인한다. 어긋난 채로 올라가면 모든 PC 가 목록을 거부한다
_i, _f = json.loads(idx_path.read_bytes()), feed_path.read_bytes()
if _i["feed_sha256"] != hashlib.sha256(_f).hexdigest() or _i["feed_version"] != json.loads(_f)["feed_version"]:
    raise SystemExit("index.json 과 feed.json 이 서로 맞지 않습니다. 올리지 마세요.")
print("feed {0} / {1} entries / {2}...".format(
    idx["feed_version"], idx["count"], idx["feed_sha256"][:16]))
