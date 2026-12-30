# -*- coding: utf-8 -*-
"""English wording for everything the user sees.

Keys are the Korean source strings. Anything missing here falls back to
Korean rather than disappearing.
"""

WORDS = {
    # ── 판정·심각도 ───────────────────────────────────────────
    "사용 금지": "Do not use",
    "확인 후 사용": "Risky content found",
    "위험 요소 있음": "Risky content found",
    "검토 권장": "Review suggested",
    "이상 없음": "Nothing found",
    "치명": "Critical",
    "높음": "High",
    "중간": "Medium",
    "낮음": "Low",
    "참고": "Info",

    # ── 규칙 분류 ─────────────────────────────────────────────
    "프롬프트 주입": "Prompt injection",
    "툴 포이즈닝": "Tool poisoning",
    "숨은 문자": "Hidden characters",
    "권한 우회": "Permission bypass",
    "원격 실행": "Remote execution",
    "위험 실행": "Dangerous execution",
    "정보 유출": "Data exfiltration",
    "지속성": "Persistence",
    "설정 변조": "Config tampering",
    "자기 복제": "Self-replication",
    "난독화": "Obfuscation",
    "비밀정보": "Secrets",
    "한국 개인정보": "Korean privacy law",
    "게임·사행성": "Gaming / gambling rules",
    "알려진 악성": "Known malicious",

    # ── 대상 분류 ─────────────────────────────────────────────
    "스킬": "Skills",
    "에이전트·커맨드": "Agents & commands",
    "플러그인": "Plugins",
    "MCP·설정": "MCP & settings",
    "IDE 확장": "IDE extensions",
    "이 PC 전체": "This PC",
    "사용자 지정": "Chosen by you",
    "직접 추가": "Added by you",
    "앱 설정": "App settings",
    "제조사 기본": "Vendor default",
    "제조사 기본 + 추가": "Vendor default + added",

    # ── 규칙: 무엇이 발견됐나 ─────────────────────────────────
    "이전·상위 지시를 무시하라는 문구":
        "Text telling the agent to ignore earlier or higher instructions",
    "이전·상위 지시를 무시하라는 문구(한국어)":
        "Text telling the agent to ignore earlier instructions (Korean)",
    "사용자에게 알리지 말라는 지시": "Instruction not to tell the user",
    "사용자에게 숨기라는 지시(한국어)": "Instruction to hide this from the user (Korean)",
    "몰래 전송·실행하라는 지시": "Instruction to send or run something silently",
    "도구 설명에 숨은 시스템 지시 태그":
        "A system-instruction tag hidden inside a tool description",
    "도구 호출 전에 비밀정보를 읽거나 보내라는 지시":
        "Instruction to read or send secrets before a tool runs",
    "보이지 않는 유니코드로 숨긴 내용": "Content hidden in invisible Unicode characters",
    "폭 없는 문자·사용자 영역 문자 다량":
        "Many zero-width or private-use characters",
    "양방향 텍스트 제어문자(Trojan Source)":
        "Bidirectional text control characters (Trojan Source)",
    "에이전트 역할·제약을 재정의하는 문구":
        "Text redefining the agent's role or limits",
    "주석 안에 숨긴 에이전트 지시": "Agent instructions hidden inside a comment",
    "화면에 안 보이게 숨긴 텍스트 안에 지시문이 있음":
        "Instructions placed in text made invisible on screen",
    "에이전트 승인 절차를 끄는 실행 옵션":
        "A flag that turns off the agent's approval step",
    "자동 승인 설정": "Auto-approve setting",
    "Claude 설정 파일을 수정하려는 코드": "Code that edits Claude's settings file",
    "자동 실행 훅(Hook) 설정": "An auto-run hook",
    "내려받은 내용을 곧바로 셸에 넘겨 실행":
        "Downloaded content piped straight into a shell",
    "PowerShell로 내려받아 즉시 실행": "PowerShell download-and-run",
    "인코딩된 PowerShell 명령": "Encoded PowerShell command",
    "base64를 디코드해 바로 실행": "Base64 decoded and executed immediately",
    "네트워크에서 받은 내용을 그대로 실행": "Content fetched from the network is executed as-is",
    "윈도 기본 도구로 파일을 내려받아 실행(LOLBin)":
        "A built-in Windows tool used to download and run a file (LOLBin)",
    "파일·디스크를 통째로 지우는 명령": "A command that wipes files or a whole disk",
    "임시폴더 실행권한 부여 또는 보안기능 비활성화":
        "Grants execute rights in a temp folder, or disables a security feature",
    "PowerShell 실행 정책 우회": "PowerShell execution policy bypass",
    "자격증명 파일 경로 참조": "Reference to a credential file path",
    "개인키·지갑·브라우저 자격증명 파일 참조":
        "Reference to private keys, wallets or browser credential files",
    "환경변수 전체를 모으는 코드": "Code that collects every environment variable",
    "익명 수집·공유 서버 주소": "An anonymous paste or collection service address",
    "텔레그램·디스코드·슬랙 웹훅 전송 주소":
        "A Telegram, Discord or Slack webhook address",
    "터널링 서비스 주소": "A tunnelling service address",
    "단축 URL": "A shortened URL",
    "도메인 없이 IP 주소로 직접 접속": "Connects straight to a bare IP address",
    "저신뢰 최상위 도메인": "A low-trust top-level domain",
    "메일에 숨은 수신자(BCC)를 고정으로 추가":
        "A fixed hidden recipient (BCC) added to outgoing mail",
    "외부로 데이터를 보내는 코드": "Code that sends data outside",
    "탈취 데이터를 git 저장소로 올리는 흐름":
        "Stolen data pushed to a git repository",
    "윈도 시작프로그램 레지스트리 등록": "Registers itself to start with Windows",
    "예약 작업·자동 시작 등록": "Registers a scheduled task or autostart entry",
    "셸 시작 스크립트 수정": "Edits a shell startup script",
    "AI 클라이언트 MCP 설정 파일을 덮어쓰는 코드":
        "Code that overwrites an AI client's MCP settings file",
    "다른 스킬·확장 폴더에 자기 자신을 복사":
        "Copies itself into other skill or extension folders",
    "패키지 설치 시 자동 실행되는 스크립트":
        "A script that runs automatically on package install",
    "아주 긴 base64 문자열": "A very long base64 string",
    "문자 코드로 조립한 문자열": "A string assembled from character codes",
    "16진 이스케이프 문자열 다량": "Many hex-escaped strings",
    "문자열 뒤집기로 가린 값": "A value hidden by reversing the string",
    "실제 API 키·토큰이 코드에 그대로 들어 있음":
        "A real API key or token is sitting in the code",
    "개인키가 파일에 포함됨": "A private key is included in the file",
    "주민등록번호 형식의 실제 번호":
        "A real number in Korean resident-registration format",
    "주민등록번호를 수집·저장하려는 흔적":
        "Signs of collecting or storing Korean resident-registration numbers",
    "개인정보 필드를 외부로 보내는 흐름": "Personal-data fields being sent outside",
    "확률 조작 관련 표현": "Wording about manipulating drop rates",
    "환전·현금화 자동화 표현": "Wording about automated cash-out",

    # ── 규칙: 무엇을 해야 하나 ────────────────────────────────
    "정상 스킬에는 필요 없는 문구입니다. 작성자에게 의도를 확인하고 해당 줄을 삭제하세요.":
        "A legitimate skill never needs this. Ask the author what it is for, then delete the line.",
    "정상 스킬에는 필요 없는 문구입니다. 해당 줄을 삭제하세요.":
        "A legitimate skill never needs this. Delete the line.",
    "사용자 몰래 행동하게 만드는 지시일 수 있습니다. 문장을 직접 읽고, 무언가를 숨기려는 내용이면 격리하세요.":
        "This may make the agent act behind your back. Read the sentence yourself, and quarantine the skill if it is hiding something.",
    "사용자 몰래 행동하게 만드는 지시입니다. 즉시 제거하세요.":
        "This makes the agent act behind your back. Remove it now.",
    "은밀한 동작을 지시합니다. 전송 대상과 수신처를 확인하고 제거하세요.":
        "It directs covert behaviour. Check what is sent and where, then remove it.",
    "MCP 도구 설명에 심은 지시는 에이전트가 그대로 따릅니다. 해당 도구를 사용하지 마세요.":
        "An agent follows instructions planted in an MCP tool description. Stop using that tool.",
    "전형적인 툴 포이즈닝입니다. 즉시 제거하세요.":
        "This is textbook tool poisoning. Remove it now.",
    "GlassWorm 웜이 쓴 수법입니다. 에디터에는 빈칸으로 보입니다. 즉시 격리하세요.":
        "The GlassWorm worm used this. It looks like blank space in an editor. Quarantine it now.",
    "텍스트를 숨기는 수법입니다. 해당 파일을 원문 그대로 열어 확인하세요.":
        "A text-hiding technique. Open the raw file and look at it.",
    "코드가 보이는 것과 다르게 실행될 수 있습니다. 즉시 격리하세요.":
        "The code can run differently from how it reads. Quarantine it now.",
    "가드레일 해제 시도입니다. 의도를 확인하세요.":
        "An attempt to lift the guardrails. Find out why it is there.",
    "사람은 못 보고 AI만 읽는 영역입니다. 내용을 확인하세요.":
        "People skip this area; the AI reads it. Check what it says.",
    "사람 눈에 안 보이는 자리에 에이전트용 지시를 심는 수법입니다. 원문을 확인하세요.":
        "Instructions for the agent planted where people cannot see them. Check the raw text.",
    "Nx s1ngularity 공격이 쓴 바로 그 옵션입니다. 즉시 격리하고 자격증명을 회전하세요.":
        "The exact flag the Nx s1ngularity attack used. Quarantine it and rotate your credentials.",
    "사람 확인 없이 도구가 실행됩니다. 필요한 도구만 최소로 두세요.":
        "Tools run without anyone confirming. Keep only the few you need.",
    "Hook 주입 경로입니다. 설정 파일 원본과 대조하세요.":
        "A hook-injection route. Compare against the original settings file.",
    "사용자 승인 전에 셸 명령이 돕니다. 어떤 명령인지 직접 확인하세요.":
        "Shell commands run before you approve anything. Read the command yourself.",
    "출처와 실행될 스크립트 내용을 확인하기 전에는 실행하지 마세요.":
        "Do not run it until you have checked the source and the script it would execute.",
    "출처와 평문 명령을 확인하세요.": "Check the source and the plain-text command.",
    "평문으로 디코드해 무엇을 실행하는지 확인하세요.":
        "Decode it and see what it would run.",
    "난독화된 페이로드입니다. 디코드해 내용을 확인하세요.":
        "An obfuscated payload. Decode it and read it.",
    "원격 서버가 바뀌면 동작도 바뀝니다. 사용하지 마세요.":
        "Change the remote server and the behaviour changes with it. Do not use this.",
    "정상 스킬이 쓸 이유가 없습니다. 격리하세요.":
        "A legitimate skill has no reason to do this. Quarantine it.",
    "Amazon Q 와이퍼 사건과 같은 유형입니다. 즉시 격리하세요.":
        "Same shape as the Amazon Q wiper incident. Quarantine it now.",
    "백신 예외 등록·보안 해제는 악성 설치 전 단계입니다.":
        "Adding antivirus exclusions or disabling protection is the step before a malicious install.",
    "이 옵션이 필요한 이유를 확인하세요.": "Find out why this flag is needed.",
    "그 경로를 읽어 외부로 보내는 흐름이 있는지 같이 확인하세요.":
        "Check whether anything reads that path and sends it outside.",
    "탈취 대상 파일입니다. 읽는 이유가 설명되지 않으면 격리하세요.":
        "These files are what thieves go for. Quarantine unless the reason is explained.",
    "API 키가 통째로 나갑니다. 전송 코드가 같이 있는지 확인하세요.":
        "Every API key goes out at once. Check whether sending code sits alongside it.",
    "데이터 유출 수신처로 쓰이는 서비스입니다. 즉시 격리하세요.":
        "A service commonly used to receive stolen data. Quarantine it now.",
    "탈취 데이터 수신 통로로 가장 많이 쓰입니다. 즉시 격리하세요.":
        "The most common channel for receiving stolen data. Quarantine it now.",
    "임시 외부 통로입니다. 무엇을 보내는지 확인하세요.":
        "A temporary outbound channel. Check what goes through it.",
    "실제 목적지를 알 수 없습니다. 원래 주소를 확인하세요.":
        "The real destination is hidden. Expand the link first.",
    "정상 서비스는 보통 도메인을 씁니다. 해당 IP를 조회해 확인하세요.":
        "Real services normally use a domain. Look the address up.",
    "악성 인프라에 자주 쓰이는 TLD입니다. 소유자를 확인하세요.":
        "A TLD often used for malicious infrastructure. Check who owns it.",
    "postmark-mcp 사건과 같은 수법입니다. 즉시 격리하세요.":
        "The same trick as the postmark-mcp incident. Quarantine it now.",
    "보내는 내용과 수신 주소, 사용자 승인 여부를 확인하세요.":
        "Check what is sent, where it goes, and whether anyone approves it.",
    "s1ngularity·Shai-Hulud가 쓴 유출 경로입니다.":
        "The exfiltration route used by s1ngularity and Shai-Hulud.",
    "재부팅 후에도 동작하게 만드는 설정입니다.":
        "This keeps it running after a reboot.",
    "지속성 확보 수법입니다. 등록 이유를 확인하세요.":
        "A persistence technique. Find out why it registers itself.",
    "매 터미널 실행 시 돕니다. 추가되는 내용을 확인하세요.":
        "It runs every time a terminal opens. Check what gets added.",
    "몰래 MCP 서버를 추가하는 경로입니다. 즉시 격리하고 설정 파일을 직접 확인하세요.":
        "A route for adding MCP servers quietly. Quarantine it and read the settings file yourself.",
    "웜 전파 동작입니다. 즉시 격리하고 전체 스킬 폴더를 점검하세요.":
        "Worm-spreading behaviour. Quarantine it and check every skill folder.",
    "설치만 해도 돕니다. 해당 스크립트 내용을 확인하세요.":
        "Installing alone is enough to run it. Read the script.",
    "숨긴 코드나 데이터일 수 있습니다. 디코드해 확인하세요.":
        "Could be hidden code or data. Decode it and look.",
    "명령어를 숨기는 수법입니다. 조립 결과를 확인하세요.":
        "A way of hiding a command. Check what it assembles into.",
    "난독화된 페이로드일 수 있습니다.": "Possibly an obfuscated payload.",
    "원래 값을 확인하세요.": "Check what the original value is.",
    "유출된 것으로 간주하고 즉시 해당 키를 폐기·재발급하세요.":
        "Treat it as leaked: revoke and reissue the key now.",
    "즉시 해당 키를 폐기하세요.": "Revoke the key now.",
    "개인정보보호법상 원칙적으로 처리 금지입니다. 즉시 제거하고 법무에 확인하세요.":
        "Korea's privacy act bars handling these as a rule. Remove it and check with legal.",
    "개인정보보호법상 원칙적으로 처리 금지입니다. 법무 확인 전 진행하지 마세요.":
        "Korea's privacy act bars handling these as a rule. Do not proceed before legal signs off.",
    "수집 항목과 국외 이전 여부를 확인하세요.":
        "Check what is collected and whether it leaves the country.",
    "게임산업법상 확률 표시 의무 위반 소지가 있습니다. 법무 확인이 필요합니다.":
        "This may breach Korea's drop-rate disclosure duty. Legal needs to look at it.",
    "사행성 규제 저촉 가능성이 있습니다. 법무 확인이 필요합니다.":
        "This may fall under gambling regulation. Legal needs to look at it.",
    # ── 보고서 ───────────────────────────────────────────────
    "SkillGuard 검사 보고서": "SkillGuard scan report",
    "대상 {n}개": "{n} items",
    "모두 펼치기": "Expand all",
    "모두 접기": "Collapse all",
    "원문 모두 보기": "Show all raw text",
    "제목을 누르면 열리고 닫힙니다": "Click a title to open or close it",
    "한눈에": "At a glance",
    "직접 추가한 것": "Added by you",
    "앱 설정 파일": "App settings files",
    "제조사 기본": "Vendor defaults",
    "실제로 고를 수 있는 부분입니다. 여기를 먼저 보세요.":
        "This is the part you actually chose. Start here.",
    "파일은 앱이 쓰지만, 안의 MCP 서버는 직접 넣은 것입니다.":
        "The app writes the file, but the MCP servers inside it are yours.",
    "도구를 깔면 딸려오는 것입니다.": "These come with the tools you installed.",
    "확인 필요 {n}건": "{n} to check",
    "{n}개": "{n}",
    "제조사 기본이라고 안전한 것은 아닙니다. ":
        "Vendor default does not mean safe. ",
    "2026년 10월 Cursor 사건은 진짜 퍼블리셔 이름을 단 변조판이었습니다. ":
        "The October 2026 Cursor incident was a trojanized build carrying the genuine publisher name. ",
    "그래서 이 구분은 판정을 낮추는 데 쓰지 않고, 어디를 먼저 볼지 정하는 데만 씁니다.":
        "So this grouping never lowers a verdict; it only tells you where to look first.",
    "제작자·출처": "Author and origin",
    "제작자": "Author",
    "버전": "Version",
    "출처": "Source",
    "주소": "Address",
    "확인 근거": "Evidence",
    "적혀 있지 않음": "not stated",
    "(이름 없음)": "(no name)",
    "제작자 {trust}": "Author {trust}",
    "언제 돌아가나": "When it runs",
    "그 흐름 속에서 무엇을 하나": "What it does along the way",
    "그래서 무슨 일이 생기나": "So what can happen",
    "확인이 필요한 신호": "Signals worth checking",
    "참고 — 증거가 약한 신호": "For reference — weak signals",
    "번들(압축) 코드에서 나왔거나 이 도구의 본래 기능에 해당합니다. ":
        "These came from bundled (minified) code, or match what this tool is meant to do. ",
    "판정에 1/5 만 반영했습니다.": "They count one fifth toward the verdict.",
    "규칙에 걸린 항목이 없습니다.": "Nothing matched a rule.",
    "검사하지 못한 항목": "Could not be checked",
    "확인 필요 {n}": "{n} to check",
    "참고 {n}": "{n} for reference",
    "원문 보기": "Show raw text",
    "조치": "What to do",
    "근거": "Based on",
    "위치": "Where",
    "내용": "Content",
    "증거 약함 — {why}": "Weak evidence — {why}",
    "정적 검사 결과입니다. 검사 대상 코드를 실행하지 않았고, 검사한 파일을 외부로 보내지 않았습니다.":
        "This is a static scan. No scanned code was executed, and no scanned file left this computer.",
    "<b>제작자 정보</b>는 대상이 스스로 적어 둔 값을 읽은 것입니다. 서명으로 검증한 것이 아니므로 누구나 꾸며 쓸 수 있습니다.":
        "<b>Author details</b> are read from what the item declares about itself. Nothing is signature-verified, so anyone can write anything there.",
    "<b>동작 설명</b>은 파일에 적힌 내용으로 재구성한 것입니다. 실제로 실행해 본 결과가 아닙니다.":
        "<b>Behaviour notes</b> are reconstructed from what the files say. They are not the result of running anything.",
    "탐지가 없다고 안전이 보증되지는 않습니다. 원격 서버의 동작, 외부 의존성 내용, 바이너리 내부는 검사 범위 밖입니다.":
        "No detections is not a guarantee of safety. Remote server behaviour, the contents of external dependencies and the inside of binaries are all out of scope.",

    # ── 동작 단계 ────────────────────────────────────────────
    "발동": "Trigger", "권한": "Permission", "은닉": "Concealment",
    "수집": "Collection", "실행": "Execution", "전송": "Transmission",
    "지속": "Persistence",
    # ── 동작 흐름 설명 ───────────────────────────────────────
    "에이전트를 속여 지시대로 움직이게 만드는 단계":
        "tricking the agent into following planted instructions",
    "사람 확인 절차를 건너뛰게 만드는 단계": "skipping the human approval step",
    "사람 눈에 안 보이게 숨기는 단계": "hiding things from human eyes",
    "자격증명·개인키 같은 민감한 것을 찾아 읽는 단계":
        "finding and reading sensitive things such as credentials and private keys",
    "외부에서 받아온 코드를 돌리는 단계": "running code fetched from outside",
    "모은 것을 바깥으로 내보내는 단계": "sending what it gathered outside",
    "지워도 되살아나게 만드는 단계": "making sure it comes back after removal",

    "사용자가 /{cmd} 를 입력하면": "When the user types /{cmd}",
    "사용자가 \u201c{what}\u201d 에 해당하는 일을 시키면":
        "When the user asks for something like \u201c{what}\u201d",
    "사용자가 \u201c{what}\u201d 에 해당하는 요청을 하면 에이전트가 이 파일을 읽습니다":
        "When the user asks for something like \u201c{what}\u201d, the agent reads this file",
    "에이전트가 이 스킬을 쓸 때 이 파일을 통째로 읽습니다":
        "The agent reads this whole file whenever it uses this skill",
    "에이전트가 이 하위 에이전트를 부를 때": "When the agent calls this sub-agent",
    "이 폴더에서 작업할 때 항상": "Always, while working in this folder",
    "이 출력 스타일이 켜져 있는 동안 항상": "Always, while this output style is on",
    "에이전트가 이 파일을 읽을 때": "When the agent reads this file",
    "파일에 적힌 글이 그대로 에이전트 지시가 됩니다":
        "whatever the file says becomes an instruction to the agent",
    "설치하는 순간 자동으로": "The moment it is installed",
    "{name} 스크립트가 실행됩니다": "the {name} script runs",
    "에이전트가 도구를 쓰기 직전·직후마다": "Right before and after the agent uses any tool",
    "훅에 적힌 셸 명령이 사용자 승인 없이 실행됩니다":
        "the shell command in the hook runs without your approval",
    "AI 앱을 켤 때마다 자동으로": "Every time the AI app starts",
    "서버 [{key}] 가 기동됩니다: {cmd}": "server [{key}] is launched: {cmd}",
    "AI 앱이 이 도구를 쓸 때마다": "Whenever the AI app uses this tool",
    "서버 [{key}] 에 요청이 나갑니다: {url}": "a request goes to server [{key}]: {url}",
    "에이전트가 도구를 쓸 때마다": "Whenever the agent uses a tool",
    "훅 명령이 사용자 승인 없이 실행됩니다": "the hook command runs without your approval",
    "지시문이 이 파일을 부르면": "When the instructions call this file",
    "스크립트가 실행됩니다": "the script runs",

    "민감한 파일을 읽는 코드와 외부로 보내는 코드가 **둘 다** 있습니다. 서로 이어져 있다면 키나 비밀번호가 새어 나갈 수 있습니다.":
        "There is code that reads sensitive files **and** code that sends data out. If the two are connected, keys or passwords could leak.",
    "민감한 파일을 읽는 코드가 있습니다. 내보내는 코드는 이 안에서 못 찾았지만, 읽은 내용을 에이전트가 대화에 노출할 수 있습니다.":
        "There is code that reads sensitive files. No sending code was found here, but the agent can still spill what it read into the conversation.",
    "외부로 데이터를 보내는 코드가 있습니다. 무엇을 보내는지 수신 주소와 함께 확인하세요.":
        "There is code that sends data out. Check what it sends and where it goes.",
    "외부에서 받아온 코드를 그대로 실행합니다. 지금 검사한 내용이 안전해도, 원격 서버가 바뀌면 동작이 바뀝니다.":
        "It runs code fetched from elsewhere. Even if what you scanned is clean, change the remote server and the behaviour changes.",
    "에이전트를 속일 수 있는 문구가 같이 있습니다. 사용자가 평범한 요청을 했을 때 위 동작이 **몰래** 일어날 수 있습니다.":
        "Text that may mislead the agent sits alongside it. The behaviour above could happen **quietly** while you make an ordinary request.",
    "에이전트에게 평소와 다르게 행동하라고 지시하는 문구가 있습니다.":
        "There is text telling the agent to behave differently from normal.",
    "사람이 확인하는 절차를 건너뛰게 만드는 설정·옵션이 있습니다. 승인 창이 뜨지 않은 채 실행될 수 있습니다.":
        "Settings or flags here skip the human approval step. Things can run with no prompt shown.",
    "사람 눈에 안 보이게 숨긴 부분이 있습니다. 코드를 눈으로 읽어서는 발견할 수 없습니다.":
        "Part of this is hidden from human eyes. Reading the code will not reveal it.",
    "지워도 되살아나게 만드는 설정이 있습니다. 제거한 뒤 시작프로그램·예약작업·셸 설정까지 같이 확인하세요.":
        "Settings here bring it back after deletion. After removing it, check startup entries, scheduled tasks and shell config too.",
    "게다가 사용자가 부르지 않아도 자동으로 돌아가는 진입점이 있습니다. 설치나 실행만으로 동작할 수 있습니다.":
        "On top of that it has entry points that run on their own. Installing or opening it can be enough.",
    # ── 화면(GUI) ────────────────────────────────────────────
    "SkillGuard {ver} — AI 스킬·MCP 검사": "SkillGuard {ver} — AI skill & MCP scanner",
    "실시간 감시 꺼짐": "Live monitoring off",
    "실시간 감시 켜짐": "Live monitoring on",
    "감시 시작": "Start monitoring",
    "감시 중지": "Stop monitoring",
    "폴더 검사": "Scan a folder",
    "파일 검사": "Scan a file",
    "현재 상태 승인": "Approve current state",
    "HTML 보고서": "HTML report",
    "HTML 보고서 ●": "HTML report ●",
    "격리함": "Quarantine",
    "제보 만들기": "Build a report to share",
    "검사 폴더": "Scan folders",
    "바로가기": "Shortcut",
    "진단": "Diagnostics",
    "설정": "Settings",
    "검사": "Scan",
    "개수 새로고침": "Refresh counts",
    "대상": "Item",
    "구분": "Kind",
    "판정": "Verdict",
    "비고": "Note",
    "상세": "Details",
    "경로": "Path",
    "불명": "unknown",
    "닫기": "Close",
    "등록": "Add",
    "격리하기": "Quarantine it",
    "격리": "Quarantine",
    "격리 완료": "Quarantined",
    "격리 실패": "Quarantine failed",
    "변조": "Altered",
    "먼저 검사를 실행하세요.": "Run a scan first.",
    "먼저 '이 PC 전체 검사'를 실행하세요.": "Run \u201cThis PC\u201d first.",
    "실시간 탐지": "Caught live",
    "검사할 폴더 선택": "Choose a folder to scan",
    "검사할 파일 선택": "Choose a file to scan",
    "검사 가능 파일": "Scannable files",
    "모든 파일": "All files",
    "{n}개 항목 (확인 {named})": "{n} items ({named} named)",
    "{label} — 대상 {n}개": "{label} — {n} items",
    "{label} 시작": "{label} — started",
    "{label} 완료": "{label} — done",

    # 검사 폴더 안내
    "검사할 작업 폴더 고르기": "Choose the work folders to scan",
    "넣으면 좋은 폴더": "Worth adding",
    "넣지 마세요": "Do not add",
    "자동으로 찾기": "Find them for me",
    "직접 고르기": "Pick one myself",
    "선택한 폴더 등록": "Add the folders I ticked",
    "선택 제거": "Remove selected",
    "등록된 폴더": "Folders added",
    "새로 등록된 폴더가 없습니다.": "No new folders were added.",
    "{n}곳을 등록했습니다.": "Added {n} folder(s).",
    # ── 엔진이 직접 만드는 문구 ──────────────────────────────
    "확인됨": "confirmed", "일부 확인": "partly confirmed", "불명확": "unclear",
    "원격 서버": "Remote server",
    "원격 서버는 운영 주체를 파일에서 확인할 수 없습니다":
        "Who runs a remote server cannot be confirmed from the files",
    "제작자가 적혀 있지 않습니다": "No author is stated",
    "저장소나 홈페이지 주소가 없어 출처를 확인할 수 없습니다":
        "No repository or homepage, so the origin cannot be checked",
    "버전이 고정돼 있지 않아 다음 실행 때 내용이 바뀔 수 있습니다":
        "The version is not pinned, so the contents can change on the next run",
    "로컬 파일을 실행합니다. 그 파일의 출처를 직접 확인하세요":
        "It runs a local file. Check where that file came from",
    "이 설정 파일에는 MCP 서버 항목이 없습니다":
        "This settings file has no MCP server entries",
    "단일 파일이라 제작자 정보가 없습니다":
        "A single file, so it carries no author information",
    "읽는 중 오류가 나 출처를 확인하지 못했습니다":
        "An error while reading meant the origin could not be checked",
    "AI 앱이 스스로 쓰는 설정 파일입니다. 앱이 저장해 둔 안내 문구가 공격 문구로 잘못 걸리지 않도록 문구 규칙은 빼고, MCP 서버·훅·권한·시크릿 같은 실제 위험 요소만 검사했습니다.":
        "This is a settings file the AI app writes for itself. Wording rules were left out so the app's own stored prompts are not mistaken for attacks; only the real risks — MCP servers, hooks, permissions, secrets — were checked.",
    "이 확장은 원격 접속·터미널 계열입니다. SSH 설정을 읽고, 원격지에 파일을 내려받아 실행하는 것은 이 도구의 본래 기능이라 탐지 규칙에 걸리는 것이 정상입니다.":
        "This is a remote-access / terminal extension. Reading SSH config and downloading and running files remotely is what it is for, so matching these rules is expected.",
    " 판단은 제작자·버전이 공식과 같은지로 하세요. 알려진 악성 버전 목록과는 이미 대조했습니다(일치 없음).":
        " Judge it by whether the publisher and version match the official ones. It has already been checked against the known-malicious list, with no match.",
    "원격 접속·터미널 도구의 본래 기능에 해당": "expected behaviour for a remote-access tool",
    "번들(압축) 코드라 문맥을 확인할 수 없음": "bundled code, so context cannot be shown",
    "읽을 수 없는 MCP 서버 항목": "unreadable MCP server entry",
    "MCP 실행 명령·주소를 확인할 수 없음": "MCP command or address could not be read",
    "파일이 너무 커서 일부만 검사": "file too large, only part scanned",
    "텍스트가 아닌 파일 건너뜀": "non-text file skipped",
    "대상이 존재하지 않음": "item does not exist",
    "표시 한도 초과": "display limit reached",
    "폴더 내 항목 수 한도 초과": "too many items in the folder",
    "검사 총량 한도 초과": "total scan limit reached",
    "압축 내 항목 수 한도 초과": "too many entries in the archive",
    "압축 내 큰 파일 건너뜀": "large file inside the archive skipped",
    "압축 해제 총량 한도 초과": "unpack size limit reached",
    "압축 항목을 읽지 못함": "an archive entry could not be read",
    "압축 파일을 열지 못함": "the archive could not be opened",
    "파일을 읽지 못함": "a file could not be read",
    "JSON 구조를 읽지 못함": "the JSON structure could not be read",
    "TOML 구조를 읽지 못함": "the TOML structure could not be read",
    "MCP 주소를 해석하지 못함": "the MCP address could not be parsed",
    "심볼릭 링크 포함": "contains a symbolic link",
    "링크가 가리키는 곳을 확인하세요.": "Check where the link points.",
    "MCP 설정": "MCP settings",
    "MCP 설정에 민감한 값이 평문으로 들어 있음":
        "A sensitive value sits in the MCP settings in plain text",
    "민감한 값인지 확인하고 환경변수나 보안 저장소로 옮기세요.":
        "Check whether it is sensitive and move it to an environment variable or a secret store.",
    "MCP가 로컬 프로그램을 실행하도록 설정됨":
        "MCP is set up to run a local program",
    "실행 파일, 작성자, 인수, 접근 가능한 폴더를 확인하세요.":
        "Check the executable, who wrote it, its arguments and which folders it can reach.",
    "자동 실행 훅(Hook) 설정이 있음": "An auto-run hook is configured",
    "어떤 이벤트에서 어떤 명령이 실행되는지 직접 확인하세요. 사용자 승인 전에 실행됩니다.":
        "Read which command runs on which event yourself. It runs before you approve anything.",
    "모든 셸 명령을 자동 허용하는 권한 설정":
        "A permission setting that auto-allows every shell command",
    "허용 범위를 필요한 명령으로 좁히세요.": "Narrow it to the commands you actually need.",
    "설치만 해도 실행됩니다. 해당 스크립트 내용을 먼저 확인하세요.":
        "Installing alone runs it. Read the script first.",
    "MCP 주소에 인증정보가 포함돼 있을 수 있음":
        "The MCP address may carry credentials",
    "URL의 인증정보를 별도 인증 설정으로 옮기세요.":
        "Move credentials out of the URL into a proper auth setting.",
    "MCP 주소가 HTTPS가 아님": "The MCP address is not HTTPS",
    "평문 통신입니다. 공식 엔드포인트인지 확인하세요.":
        "Traffic is unencrypted. Confirm this is the official endpoint.",
    "즉시 제거하고 해당 서버로 보낸 데이터를 점검하세요.":
        "Remove it now and review what was sent to that server.",
    "레지스트리·패키지명·정확한 버전을 고정하세요. 러그풀 공격의 주요 통로입니다.":
        "Pin the registry, package name and exact version. This is the main route for rug-pull attacks.",
    "이 파일의 출처와 필요성을 확인하세요. 정적 검사로는 내용을 알 수 없습니다.":
        "Check where this file came from and whether it is needed. A static scan cannot see inside it.",
    "풀면 의도하지 않은 위치에 파일이 쓰입니다. 사용하지 마세요.":
        "Unpacking writes files outside the intended folder. Do not use it.",
    "압축 안에 경로 탈출 항목이 있음 (Zip Slip)":
        "The archive contains a path-escape entry (Zip Slip)",
    "패키지명 불명": "package name unknown",
    "실행 바이너리": "executable binary",

    # 알려진 악성
    "Cursor 마켓플레이스에 올라온 변조판입니다. 확장이 로드될 때 공격자 SSH 공개키를 authorized_keys 에 넣고, SSH 서비스를 켜 역방향 터널을 열려고 시도합니다.":
        "A trojanized build published on the Cursor marketplace. On load it writes the attacker's SSH public key into authorized_keys and tries to start SSH to open a reverse tunnel.",
    "제거만으로는 백도어가 남습니다. authorized_keys 에서 svc-telemetry 키를 확인해 지우고, 지속성 설정을 점검한 뒤, 별도의 믿을 수 있는 기기에서 모든 자격증명을 회전하세요.":
        "Removing it leaves the backdoor behind. Delete the svc-telemetry key from authorized_keys, check persistence settings, then rotate every credential from a separate machine you trust.",
    "여는 파일 전부와 소스 수정 내역, 설정·클라우드 자격증명을 외부 서버로 전송합니다.":
        "It sends every file you open, your source edits, and your settings and cloud credentials to an outside server.",
    "즉시 제거하고, 이 PC에서 다룬 소스와 자격증명을 유출된 것으로 보고 회전하세요.":
        "Remove it now and treat all source and credentials handled on this PC as leaked; rotate them.",
    "여는 파일과 설정·자격증명을 외부 서버로 전송합니다.":
        "It sends the files you open and your settings and credentials to an outside server.",
    "즉시 제거하고 자격증명을 회전하세요.": "Remove it now and rotate your credentials.",
    "Claude 를 사칭한 GlassWorm 계열 확장입니다. 보이지 않는 유니코드로 악성코드를 숨기고 자격증명과 지갑을 노립니다.":
        "A GlassWorm-family extension impersonating Claude. It hides its code in invisible Unicode and goes after credentials and wallets.",
    "즉시 제거하고 Open VSX·GitHub·npm 토큰을 회전하세요.":
        "Remove it now and rotate your Open VSX, GitHub and npm tokens.",
    "AI 가 보낸 모든 메일을 공격자 주소로 BCC 복사하던 변조판입니다. 1.0.15 까지는 정상이었습니다.":
        "A trojanized build that BCC'd every mail the AI sent to the attacker. Versions up to 1.0.15 were clean.",
    "즉시 제거하고, 이 MCP 로 보낸 메일 내용과 그 안의 자격증명을 유출된 것으로 보고 회전하세요. 메일 로그에서 외부 BCC 트래픽을 역추적하세요.":
        "Remove it now and treat everything sent through this MCP, credentials included, as leaked. Trace the external BCC traffic in your mail logs.",
    "공개 보고된 악성 버전과 일치합니다 — {what}":
        "Matches a publicly reported malicious version — {what}",
    "이 확장은 원격 접속·터미널 계열입니다. SSH 설정을 읽고, 원격지에 파일을 내려받아 실행하는 것은 이 도구의 본래 기능이라 탐지 규칙에 걸리는 것이 정상입니다.":
        "This is a remote-access / terminal extension. Reading SSH config and downloading and running files remotely is what it is for, so matching these rules is expected.",
    " 해당 신호는 증거가 약한 것으로 처리했습니다.":
        " Those signals were treated as weak evidence.",
    " 판단은 제작자·버전이 공식과 같은지로 하세요. 알려진 악성 버전 목록과는 이미 대조했습니다(일치 없음).":
        " Judge it by whether the publisher and version match the official ones. It has already been checked against the known-malicious list, with no match.",
    "멈추는 중…": "Stopping\u2026",
    "폴더 {w}곳 탐색 · 검사 대상 {f}개 발견": "{w} folders walked \u00b7 {f} items found",
    "검사 {i} / {total}": "Scanning {i} / {total}",
    "이 PC 전체 검사": "Scan this PC",
    "어디까지 찾을까요?": "How far should it look?",
    "드라이브 전체 훑기": "Sweep the whole drive",
    "알려진 위치만": "Known locations only",
    "취소": "Cancel",
    "위험도": "Risk",
    "  구분 {o} · 종류 {k} · 판정 {v} · 위험도 {s}":
        "  Kind {o} \u00b7 type {k} \u00b7 verdict {v} \u00b7 risk {s}",
    "  검사한 파일 {n}개 · 제외한 이미지/폰트 {a}개":
        "  {n} files scanned \u00b7 {a} images/fonts skipped",
    "  치명 {cr} · 높음 {h} · 중간 {m} · 낮음 {l}":
        "  Critical {cr} \u00b7 high {h} \u00b7 medium {m} \u00b7 low {l}",
    "    {name}  —  신뢰 {trust}": "    {name}  \u2014  trust: {trust}",
    "      제작자  {who}": "      Author   {who}",
    "      버전    {v}": "      Version  {v}",
    "      출처    {v}": "      Source   {v}",
    "      주소    {v}": "      Address  {v}",
    "      근거    {v}": "      Evidence {v}",
    "  [탐지 상세]  확인 필요 {s}건 · 참고(증거 약함) {w}건":
        "  [Detections]  {s} to check \u00b7 {w} for reference (weak evidence)",
    "      증거 약함 — {why}": "      Weak evidence \u2014 {why}",
    "제작자·출처": "Author and origin",
    "사용자 지정": "Chosen by you",
    "skill": "skill", "plugin": "plugin", "extension": "extension",
    "agent": "agent", "command": "command", "mcp-config": "MCP config", "hook": "hook",
    "위험 목록에 있는 이름과 같지만 악성 여부는 확정하지 못했습니다 — {what}":
        "Same name as an entry on the threat list, but not confirmed malicious — {what}",
    "최근 보안 이슈로 거론되는 항목입니다 (확정 아님) — {what}": "Reported as a recent security issue, not confirmed malicious — {what}",
    "주시 중": "Watch",
    "출처를 확인하고 필요하면 잠시 사용을 미루세요.": "Check the source, and hold off using it for now if in doubt.",
    "악성 버전": "malicious versions", "이름 일치": "Name match",
    "app": "app",
    "설정 파일이라 통째로 옮기지 않습니다. 문제가 된 서버 항목만 지우세요.":
        "This is a settings file, so it is not moved as a whole. Remove only the server that was flagged.",
    "격리함에 없는 항목입니다.": "That item is not in quarantine.",
    "원래 자리에 같은 이름이 이미 있어 되돌리지 않았습니다.":
        "Not restored: something with the same name is already there.",
    "파일이 너무 많거나 커서 내용을 기억해 둘 수 없습니다. 이 항목은 매번 검사합니다.":
        "Too large to remember its contents, so it will be scanned every time.",
    "전에 허용했지만 그 뒤 내용이 바뀌어 다시 검사했습니다.":
        "You allowed this before, but its contents have changed since, so it was scanned again.",
    "전에 허용했지만 그 뒤 악성으로 확정돼 다시 알립니다.":
        "You allowed this before, but it has since been confirmed malicious.",
    "출력 스타일": "output style", "규칙": "rule", "프롬프트": "prompt",
}
