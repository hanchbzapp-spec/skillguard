/* 화면 문구의 영어 사전.
 *
 * 파이썬 쪽(i18n.py)과 같은 방식이다 — 한국어 원문을 열쇠로 쓴다.
 * 사전에 없으면 한국어가 그대로 나온다. 번역이 빠져도 화면은 깨지지 않는다.
 *
 * TF() 는 자리표({name})를 쓴다. 언어마다 말 순서가 달라서
 * 조각을 이어붙이면 영어가 어색해진다 — "Skills 검사" 가 아니라 "Scan skills".
 */
const WORDS = {
  /* ── 왼쪽 메뉴 ── */
  "검사": "Scan",
  "이 PC 전체": "This PC",
  "폴더 검사": "Folder",
  "파일 검사": "Single file",
  "결과": "Results",
  "HTML 보고서": "HTML report",
  "격리함": "Quarantine",
  "격리함 · 허용 목록": "Quarantine · Allowed",
  "허용 목록": "Allowed",
  "허용함": "Allowed",
  "허용 · 건너뜀": "Allowed · skipped",
  "허용 해제": "Stop allowing",
  "되돌리기": "Restore",
  "비어 있습니다.": "Nothing here.",
  "확인했음 · 계속 사용": "I checked it · keep using",
  "허용하지 못했습니다.": "Could not allow this item.",
  "해제함 — 다음 검사부터 다시 봅니다": "Removed — it will be scanned again next time",
  "내용이 그대로라 검사를 건너뛴 것": "unchanged since you allowed them, so not scanned",
  "이 항목은 공개 보고된 악성과 일치합니다.\n허용하면 다음 검사부터 알리지 않습니다.\n\n정말 허용할까요?": "This matches a publicly reported malicious item.\nIf you allow it, later scans will not warn you.\n\nAllow it anyway?",
  "다음 검사부터 이 항목을 건너뜁니다.\n내용이 바뀌거나 새로 악성으로 확정되면 다시 알립니다.\n\n허용할까요?": "Later scans will skip this item.\nYou will be warned again if its contents change or it is confirmed malicious.\n\nAllow it?",
  "여러 항목이 함께 든 파일이라 통째로 격리하지 않습니다. 위에 나온 서버 항목만 설정에서 지우세요.": "This file holds several entries, so it is not moved as a whole. Remove only the server named above from your settings.",
  "지우지 않고 따로 옮겨 둔 것입니다. 되돌리면 원래 자리로 갑니다.": "Moved aside, not deleted. Restoring puts an item back where it was.",
  "괜찮다고 판단해서 검사를 건너뛰는 것입니다. 내용이 바뀌거나 새로 악성으로 확정되면 다시 검사해서 알립니다.": "Items you judged safe, so scans skip them. If the contents change or the item is confirmed malicious, it is scanned and reported again.",
  "지우지 않고 격리 폴더로 옮깁니다. 언제든 되돌릴 수 있습니다.": "It is moved aside, not deleted. You can restore it at any time.",
  "스킬가드에 제보하기": "Report it to SkillGuard",
  "파일은 빼고 탐지 기록만 보내기": "Leave the files out and send only the scan record",
  "보내는 내용 그대로 보기": "See exactly what is sent",
  "이름·이메일·IP 주소는 받지 않거나 저장하지 않습니다. 파일 사본은 90일, 탐지 기록은 400일 뒤 지웁니다.": "We do not ask for your name or email, and your IP address is not stored. File copies are deleted after 90 days, scan records after 400.",
  "취소": "Cancel",
  "격리하고 제보하기": "Quarantine and report",
  "제보하는 중…": "Reporting…",
  "방금 찾은 이 스킬을 지금 다른 누군가도 설치하고 있을지 모릅니다. 제보해 주시면 직접 확인해서, 위험한 것이 맞으면 다음 위험 목록에 올려 다른 사용자에게도 경고하겠습니다.": "Someone else may be installing this right now. If you report it, we will review it ourselves, and if it is dangerous we will add it to the next threat list so other users are warned too.",
  "이 항목은 위험한지 아직 분명하지 않습니다. 제보해 주시면 진짜 위험인지, 잘못 걸린 것인지 가려내는 데 쓰겠습니다.": "It is not yet clear whether this one is dangerous. Your report helps us tell a real threat from a false alarm.",
  "보내는 것: 탐지 기록만. 파일은 보내지 않습니다.": "What is sent: the scan record only. No files.",
  "제보를 잘 받았습니다. 확인해서 다음 위험 목록에 쓰겠습니다. 고맙습니다.": "Report received. We will review it for the next threat list. Thank you.",
  "격리는 됐지만 제보는 보내지 못했습니다.": "It is quarantined, but the report did not go through.",
  "감시": "Monitoring",
  "실시간 감시 꺼짐": "Live monitoring off",
  "실시간 감시 켜짐 · 감시할 폴더 없음": "Live monitoring on · nothing to watch",
  "정리": "Maintenance",
  "설정": "Settings",
  "검사 폴더 · 언어": "Folders · language",
  "결과 항목은 검사한 뒤에 켜집니다": "Result items turn on after a scan",
  "버전": "version",
  "새 버전": "Update",
  "눌러서 업데이트 확인": "Click to check for updates",
  "위험 정보 확인 중…": "Checking threat data…",
  "위험 정보 아직 안 받음": "Threat data not downloaded yet",

  /* ── 시작 화면 ── */
  "아직 검사하지 않았습니다": "Nothing scanned yet",
  "이 PC에 설치된 AI 스킬·에이전트·플러그인·MCP 설정을 찾아서,":
    "Finds the AI skills, agents, plugins and MCP configs on this PC and checks",
  "숨은 지시문이나 자격증명을 빼내는 코드가 있는지 확인합니다.":
    "them for hidden instructions and credential-stealing code.",
  "이 PC 전체 검사": "Scan this PC",
  "개 대상 · 드라이브 전체 훑기": " targets · full drive sweep",
  "검사할 드라이브": "Drives to scan",
  "디스크가 여러 개면 전체를 보는 데 오래 걸립니다. 필요한 것만 고르세요.":
    "Scanning every disk takes a long time. Pick only the ones you need.",
  "여유 {free} / {total}": "{free} free of {total}",
  "개 대상": " targets",
  "알려진 위치만 빠르게": "Known locations only (faster)",

  /* ── 검사 중 ── */
  "검사 중": "Scanning",
  "대기": "Waiting",
  "찾는 중": "Finding",
  "중지": "Stop",
  "완료": "Done",
  "개 발견": " found",
  "남은 시간 약 ": "about ",
  "분": "m",
  "초": "s",

  /* ── 결과 ── */
  "검사를 마쳤습니다": "Scan complete",
  "확인이 필요한 항목이 있습니다": "Some items need your attention",
  "걸린 것 없음": "Nothing found",
  "다시 검사": "Scan again",
  "HTML 보고서 열기": "Open HTML report",
  "격리하기": "Quarantine",
  "격리함으로 옮김": "Moved to quarantine",
  "격리 실패": "Could not quarantine",
  "검사하지 못한 항목": "Items that could not be scanned",
  "항목을 고르면 여기에 자세히 나옵니다.": "Pick an item to see the details here.",
  "이 조건에 해당하는 항목이 없습니다.": "No items match this filter.",
  "탐지 상세": "Findings",
  "언제 돌아가나": "When it runs",
  "그래서 무슨 일이 생기나": "What happens then",
  "참고": "Notes",
  "점": " pts",
  " · 증거 약함": " · weak evidence",

  /* ── 판정 ── */
  "사용 금지": "Do not use",
  "확인 후 사용": "Check before using",
  "검토 권장": "Worth a look",
  "이상 없음": "Looks fine",
  "●●● 사용 금지": "●●● Do not use",
  "●●○ 위험 요소 있음": "●●○ Risky content found",
  "●○○ 참고만": "●○○ Informational",
  "○○○ 걸린 것 없음": "○○○ Nothing found",
  "위험 요소 있음": "Risky content found",
  "위험 요소 있음 · 먼저 보세요": "Risky content found · look first",
  "공개 보고된 악성과 일치합니다. 격리를 권합니다.": "This matches publicly reported malware. We recommend quarantining it.",
  "파일 안에 특히 위험한 내용이 있습니다. 아래 문장을 읽기 전에는 쓰지 마세요.": "This file holds content that is especially risky. Do not use it before you read the lines below.",
  "파일 안에 위험할 수 있는 내용이 적혀 있습니다. 악성이라는 뜻은 아닙니다. 아래 문장을 보고 쓸지 말지 직접 정하세요.": "This file contains something that can be risky. That does not mean it is malicious. Read the lines below and decide for yourself.",
  "참고만": "Informational",

  /* ── 출처 구분 ── */
  "직접 추가": "Added by you",
  "제조사 기본": "Shipped by the vendor",
  "도구를 깔면 딸려오는 것": "Comes with the tool you installed",
  "실제로 고른 것 — 여기를 먼저": "What you actually chose — start here",
  "앱 설정 파일": "App config file",
  "파일은 앱이 쓰지만 MCP 서버는 내가 넣은 것":
    "The file belongs to the app, but you added the MCP servers",
  "폴더": "Folder",
  "파일": "File",
  "이 ": "this ",
  "전체 ": "all ",
  "또는 ": "or ",

  /* ── 설정 ── */
  "검사 폴더": "Scan folders",
  "바탕 화면·Documents 밖에 있는 작업 폴더를 등록해 두면 평소 검사에 같이 포함됩니다.\n        드라이브 전체 검사에는 영향을 주지 않습니다.":
    "Register work folders that live outside Desktop and Documents and they'll be included in normal scans. This does not affect a full drive sweep.",
  "폴더 추가": "Add folder",
  "등록된 폴더가 없습니다.": "No folders registered.",
  "삭제": "Remove",
  "언어": "Language",
  "보통은 Windows 언어를 따릅니다. 바꾸면 다음에 열 때부터 적용됩니다.":
    "Follows your Windows language by default. A change takes effect next time you open it.",
  "한국어": "한국어",
  "저장했습니다.": "Saved.",
  "저장하지 못했습니다.": "Could not save.",
  "회사 Git 폴더나 작업 폴더가 바탕 화면·Documents 밖에 있다면":
    "If your repositories or work folders live outside Desktop and Documents,",
  "설정 → 검사 폴더": "Settings → Scan folders",
  "에서 한 번만 등록해 두세요.": "— register them once there.",

  /* ── 업데이트 ── */
  "업데이트": "Updates",
  "트레이에 떠 있는 동안 하루 한 번 스스로 확인합니다.\n        위험 정보는 해시를 확인한 뒤 자동으로 반영하고,":
    "While it sits in the tray it checks once a day. Threat data is verified by hash and applied automatically,",
  "프로그램 새 버전은 알리기만 합니다.": "but a new version of the program is only announced, never installed.",
  "코드를 자동으로 받아 실행하는 것이 바로 이 도구가 잡아내려는 공격 경로이기 때문입니다.":
    "Downloading and running code automatically is exactly the attack path this tool exists to catch.",
  "지금 확인": "Check now",
  "최신입니다.": "Up to date.",
  "아직 확인한 적이 없습니다.": "Never checked.",
  "확인 중…": "Checking…",
  "확인하지 못했습니다.": "Could not check.",
  "확인하지 못했습니다. 사이트에 연결되지 않습니다.":
    "Could not check — the site is unreachable.",
  "받으러 가기": "Go to download",
  "닫기": "Close",
  "방금": "just now",
  "참고용 점수입니다. 쓸지 말지는 아래 내용을 보고 정하세요.": "The score is only a guide. Read the findings below and decide.",
  "감시를 켜지 못했습니다.\n": "Could not start monitoring.\n",
  "감시를 켜지 못했습니다.\n": "Could not start monitoring.\n",
};

/* 자리표를 쓰는 문구. 말 순서가 언어마다 달라서 따로 둔다. */
const PATTERNS = {
  "{name} 을(를) 원래 자리로 되돌립니다.\n다시 쓰이게 됩니다. 계속할까요?":
    "Move {name} back to where it was?\nIt will be in use again. Continue?",
  "{at} 에 허용함 · 허용할 때 판정: {was}": "Allowed {at} · verdict at the time: {was}",
  "되돌렸습니다 — {path}": "Restored — {path}",
  "{name} 검사": "Scan {name}",
  "실시간 감시 켜짐 · {n}곳": "Live monitoring on · {n} location(s)",
  "폴더 {walked}곳 · {found}개 발견": "{walked} folders · {found} found",
  "완료 · {found}개 발견": "Done · {found} found",
  "{rows}개 대상 · {when} · {sec}초 걸림": "{rows} targets · {when} · took {sec}s",
  "치명 {crit} · 높음 {high}": "{crit} critical · {high} high",
  "참고 {weak}": "{weak} informational",
  "위험 정보 {ver}": "Threat data {ver}",
  "위험 정보 {ver} · {at}": "Threat data {ver} · {at}",
  "위험 정보 {ver} 반영 ({n}건)": "Threat data {ver} applied ({n} entries)",
  "새 버전 {ver} 있음": "Version {ver} available",
  "새 버전 {ver} 있음 · {at} 확인": "Version {ver} available · checked {at}",
  "최신입니다 · {at} 확인": "Up to date · checked {at}",
  "새 버전 {ver} 이(가) 있습니다. 지금 폴더를 통째로 지우고 새로 푸세요 — 덮어쓰면 변조되거나 끼어든 파일이 남을 수 있습니다.":
    "Version {ver} is available. Delete this whole folder and unzip the new one — extracting over the old one can leave altered or added files behind.",
  "{name} 을(를) 격리할까요?": "Quarantine {name}?",
  "보내는 것: 탐지 기록과 의심 파일 사본 {n}개. 키·토큰·사용자 이름은 자동으로 가리지만 놓칠 수 있으니, 보내기 전에 아래 내용을 확인해 주세요.":
    "What is sent: the scan record and a copy of {n} suspicious file(s). Keys, tokens and user names are hidden automatically, but some may be missed, so please check the contents below first.",
  "위험도": "Risk",
};

/* 서버가 <html lang="..."> 에 넣어 준다.
   인라인 스크립트를 쓰면 CSP(보안 정책)에 걸리므로 속성으로 받는다. */
let LANG = (document.documentElement.getAttribute("lang") || "ko");
if (LANG !== "en") LANG = "ko";

function T(s) {
  if (LANG === "ko") return s;
  const v = WORDS[s];
  return v === undefined ? s : v;
}

function TF(key, vars) {
  let s = (LANG === "ko") ? key : (PATTERNS[key] === undefined ? key : PATTERNS[key]);
  for (const k in vars) s = s.split("{" + k + "}").join(vars[k]);
  return s;
}

/* 화면에 이미 박혀 있는 한국어를 바꾼다.
 * index.html 을 손대지 않아도 되도록 글자 노드를 훑는다. */
function applyLang() {
  if (LANG === "ko") return;
  document.documentElement.lang = "en";
  const walk = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  const hits = [];
  for (let n = walk.nextNode(); n; n = walk.nextNode()) {
    const raw = n.nodeValue;
    const key = raw.trim();
    if (!key || !/[가-힣]/.test(key)) continue;
    const v = WORDS[key];
    if (v !== undefined) hits.push([n, raw.replace(key, v)]);
  }
  hits.forEach(([n, v]) => { n.nodeValue = v; });

  document.querySelectorAll("[title],[placeholder],[alt]").forEach(el => {
    ["title", "placeholder", "alt"].forEach(a => {
      const v0 = el.getAttribute(a);
      if (v0 && WORDS[v0.trim()] !== undefined) el.setAttribute(a, WORDS[v0.trim()]);
    });
  });
}
