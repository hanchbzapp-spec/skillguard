-- 집계만 한다. 누가 무엇을 가졌는지는 담지 않는다.
-- IP 주소는 어디에도 저장하지 않는다.

-- 내려받기 클릭. 사람을 구분하지 않고 세기만 한다.
CREATE TABLE IF NOT EXISTS dl (
  day TEXT NOT NULL,          -- YYYY-MM-DD (UTC)
  ver TEXT NOT NULL DEFAULT '',
  cc  TEXT NOT NULL DEFAULT '',   -- 국가 두 글자. 도시·좌표는 받지 않는다
  n   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, ver, cc)
);

-- 업데이트 확인. 돌고 있는 PC 수를 세는 자리.
CREATE TABLE IF NOT EXISTS ping (
  day  TEXT NOT NULL,
  ver  TEXT NOT NULL DEFAULT '',  -- 프로그램 버전
  feed TEXT NOT NULL DEFAULT '',  -- 가지고 있는 위험 정보 버전
  cc   TEXT NOT NULL DEFAULT '',
  n    INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, ver, feed, cc)
);

-- 하루에 몇 대가 돌았는지. 설치 식별자는 월 단위 소금으로 해시해서 넣는다.
-- 원본 식별자는 서버에 남지 않고, 달이 바뀌면 같은 PC도 다른 값이 된다.
CREATE TABLE IF NOT EXISTS seen (
  day TEXT NOT NULL,
  h   TEXT NOT NULL,
  PRIMARY KEY (day, h)
);
CREATE INDEX IF NOT EXISTS ix_seen_day ON seen(day);

-- 홈페이지가 열린 횟수. 어디서 왔는지는 도메인만 남긴다.
CREATE TABLE IF NOT EXISTS visit (
  day TEXT NOT NULL,
  ref TEXT NOT NULL DEFAULT '',   -- 유입 도메인. 전체 주소는 받지 않는다
  cc  TEXT NOT NULL DEFAULT '',
  n   INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, ref, cc)
);

-- 그날의 방문자 수(중복 제외). 접속 주소와 브라우저 종류를 '그날' 의 소금과
-- 함께 해시한 값만 넣는다. 원본은 저장하지 않고, 날이 바뀌면 값이 달라진다.
CREATE TABLE IF NOT EXISTS vseen (
  day TEXT NOT NULL,
  h   TEXT NOT NULL,
  PRIMARY KEY (day, h)
);
CREATE INDEX IF NOT EXISTS ix_vseen_day ON vseen(day);
