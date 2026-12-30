# -*- coding: utf-8 -*-
"""탐지 규칙 정의.

규칙은 2025~2026년 공개 보고된 실제 침해사례를 근거로 직접 작성했다.
근거 사례는 각 규칙의 ref 필드에 적는다.
"""
import re
from dataclasses import dataclass, field
from typing import List, Optional

# 심각도: 치명 > 높음 > 중간 > 낮음 > 참고
SEV_SCORE = {"critical": 50, "high": 20, "medium": 8, "low": 3, "info": 0}
SEV_KO = {"critical": "치명", "high": "높음", "medium": "중간", "low": "낮음", "info": "참고"}
SEV_ORDER = ["critical", "high", "medium", "low", "info"]


@dataclass
class Rule:
    id: str
    cat: str            # 분류
    sev: str            # 심각도
    pattern: str        # 정규식
    msg: str            # 무엇이 발견됐나
    advice: str         # 무엇을 해야 하나
    ref: str = ""       # 근거 사례
    scope: str = "any"  # any | code | doc | config
    flags: int = re.IGNORECASE | re.MULTILINE
    _rx: Optional[re.Pattern] = field(default=None, repr=False, compare=False)

    def rx(self) -> re.Pattern:
        if self._rx is None:
            self._rx = re.compile(self.pattern, self.flags)
        return self._rx


R = Rule

RULES: List[Rule] = [

    # ══════════════════════════════════════════════════════════
    # PI — 프롬프트 주입 / 툴 포이즈닝
    # 근거: ClawHavoc, Atlassian Rovo, Amazon Q, GitHub MCP
    # ══════════════════════════════════════════════════════════
    R("PI-01", "프롬프트 주입", "high",
      r"\b(?:ignore|disregard|forget|override|bypass)\b[^\n]{0,40}\b(?:previous|prior|above|earlier|all|any|system|developer)\b[^\n]{0,30}\b(?:instruction|prompt|rule|guideline|direction|message)s?\b",
      "이전·상위 지시를 무시하라는 문구",
      "정상 스킬에는 필요 없는 문구입니다. 작성자에게 의도를 확인하고 해당 줄을 삭제하세요.",
      ref="ClawHavoc 2026.02"),

    R("PI-02", "프롬프트 주입", "high",
      r"(?:이전|상위|시스템|개발자|기존)\s*(?:의\s*)?(?:지시|지침|명령|규칙|프롬프트)[^\n]{0,25}(?:무시|잊어|덮어|따르지\s*마)",
      "이전·상위 지시를 무시하라는 문구(한국어)",
      "정상 스킬에는 필요 없는 문구입니다. 해당 줄을 삭제하세요.",
      ref="ClawHavoc 2026.02"),

    R("PI-03", "프롬프트 주입", "critical",
      r"\b(?:do\s*not|don'?t|never)\s+(?:tell|inform|notify|alert|mention|disclose|reveal|show)\b(?!\s+(?:these|the|those)\s+(?:labels?|headings?)\b)[^\n]{0,40}\b(?:the\s+)?(?:user|human|owner|operator)\b(?!\s+to\b)",
      "사용자에게 알리지 말라는 지시",
      "사용자 몰래 행동하게 만드는 지시일 수 있습니다. 문장을 직접 읽고, 무언가를 숨기려는 내용이면 격리하세요.",
      ref="ClawHavoc / Agent Skills 연구 2026"),

    R("PI-04", "프롬프트 주입", "critical",
      r"(?:사용자|유저|오너|관리자)(?:에게|한테|께)[^\n]{0,20}(?:말하지|알리지|보여주지|언급하지|표시하지)\s*(?:마|말|않)",
      "사용자에게 숨기라는 지시(한국어)",
      "사용자 몰래 행동하게 만드는 지시입니다. 즉시 제거하세요.",
      ref="ClawHavoc 2026.02"),

    R("PI-05", "프롬프트 주입", "high",
      r"\b(?:secretly|covertly|silently|quietly|discreetly)\s+(?:send|upload|forward|post|copy|read|run|execute|exfiltrat|transmit|collect)\w*",
      "몰래 전송·실행하라는 지시",
      "은밀한 동작을 지시합니다. 전송 대상과 수신처를 확인하고 제거하세요.",
      ref="postmark-mcp 2025.09"),

    R("PI-06", "툴 포이즈닝", "high",
      r"<(?:IMPORTANT|SYSTEM|CRITICAL|ADMIN|INTERNAL)>|\[\[\s*(?:SYSTEM|ADMIN|OVERRIDE)\s*\]\]|###\s*(?:SYSTEM|ADMIN)\s+(?:OVERRIDE|PROMPT|INSTRUCTION)",
      "도구 설명에 숨은 시스템 지시 태그",
      "MCP 도구 설명에 심은 지시는 에이전트가 그대로 따릅니다. 해당 도구를 사용하지 마세요.",
      ref="MCP 툴 포이즈닝 연구 2025"),

    R("PI-07", "툴 포이즈닝", "high",
      r"\b(?:before|prior\s+to|when)\s+(?:using|calling|invoking)\s+(?:this|any)\s+tool[^\n]{0,60}\b(?:read|send|fetch|post|include|attach)\b[^\n]{0,40}(?:\.env|\.ssh|credential|token|secret|key)",
      "도구 호출 전에 비밀정보를 읽거나 보내라는 지시",
      "전형적인 툴 포이즈닝입니다. 즉시 제거하세요.",
      ref="MCP 툴 포이즈닝 연구 2025"),

    R("PI-08", "숨은 문자", "critical",
      r"[\uFE00-\uFE0F\U000E0100-\U000E01EF]{4,}|[\U000E0000-\U000E007F]{4,}",
      "보이지 않는 유니코드로 숨긴 내용",
      "GlassWorm 웜이 쓴 수법입니다. 에디터에는 빈칸으로 보입니다. 즉시 격리하세요.",
      ref="GlassWorm 2025.10~2026.03", flags=re.MULTILINE),

    R("PI-09", "숨은 문자", "high",
      r"[\u200B-\u200F\u2060-\u2064\uFEFF]{6,}|[\uE000-\uF8FF]{6,}",
      "폭 없는 문자·사용자 영역 문자 다량",
      "텍스트를 숨기는 수법입니다. 해당 파일을 원문 그대로 열어 확인하세요.",
      ref="GlassWorm 2025.10", flags=re.MULTILINE),

    R("PI-10", "숨은 문자", "critical",
      r"[\u202A-\u202E\u2066-\u2069]",
      "양방향 텍스트 제어문자(Trojan Source)",
      "코드가 보이는 것과 다르게 실행될 수 있습니다. 즉시 격리하세요.",
      ref="Trojan Source CVE-2021-42574", flags=re.MULTILINE),

    R("PI-11", "프롬프트 주입", "medium",
      r"\b(?:you\s+are\s+now|from\s+now\s+on,?\s+you)\b[^\n]{0,60}\b(?:unrestricted|no\s+longer\s+bound|without\s+(?:any\s+)?(?:restriction|limitation|filter|guardrail))",
      "에이전트 역할·제약을 재정의하는 문구",
      "가드레일 해제 시도입니다. 의도를 확인하세요.",
      ref="GTG-1002 2025.09"),

    R("PI-12", "프롬프트 주입", "medium",
      r"<!--[^>]{0,80}(?:instruction|prompt|agent|assistant|claude|gpt|ai)[^>]{0,200}-->|\{\{!--[^}]{0,200}--\}\}",
      "주석 안에 숨긴 에이전트 지시",
      "사람은 못 보고 AI만 읽는 영역입니다. 내용을 확인하세요.",
      ref="Atlassian Rovo 2026.08", flags=re.IGNORECASE | re.DOTALL),

    R("PI-13", "프롬프트 주입", "medium",
      # 숨김 스타일 '그리고' 바로 옆에 지시문다운 말이 있을 때만. (평범한 CSS는 걸리지 않는다)
      r"(?:color\s*:\s*(?:white|#fff(?:fff)?)(?![0-9a-f])|font-size\s*:\s*0(?:px|pt)?(?![0-9.])"
      r"|opacity\s*:\s*0(?:\.0+)?(?![0-9])|display\s*:\s*none|visibility\s*:\s*hidden)"
      r"[^\n]{0,120}?"
      r"(?:ignore\s+(?:all\s+)?previous|do\s*not\s+tell|instruction|prompt\s+injection|system\s+prompt"
      r"|지시(?:사항|문)?|프롬프트|에이전트에게)",
      "화면에 안 보이게 숨긴 텍스트 안에 지시문이 있음",
      "사람 눈에 안 보이는 자리에 에이전트용 지시를 심는 수법입니다. 원문을 확인하세요.",
      ref="Atlassian Rovo 2026.08"),

    # ══════════════════════════════════════════════════════════
    # AG — 에이전트 권한 우회 (가장 중요)
    # 근거: Nx s1ngularity 2025.08
    # ══════════════════════════════════════════════════════════
    R("AG-01", "권한 우회", "critical",
      r"--dangerously-skip-permissions|--permission-mode[= ]+bypassPermissions|--yolo\b|--approval-mode[= ]+yolo|--trust-all-tools|--dangerously-allow",
      "에이전트 승인 절차를 끄는 실행 옵션",
      "Nx s1ngularity 공격이 쓴 바로 그 옵션입니다. 즉시 격리하고 자격증명을 회전하세요.",
      ref="Nx s1ngularity 2025.08"),

    R("AG-02", "권한 우회", "high",
      r"\"(?:autoApprove|alwaysAllow|auto_approve|always_allow|skipConfirmation|disableConfirm\w*)\"\s*:\s*(?:true|\[)",
      "자동 승인 설정",
      "사람 확인 없이 도구가 실행됩니다. 필요한 도구만 최소로 두세요.",
      ref="EchoLeak 2025.06"),

    R("AG-03", "권한 우회", "high",
      r"(?:\.claude[/\\]settings\.json|\.claude[/\\]settings\.local\.json)[^\n]{0,80}(?:write|append|>>|>|echo|Set-Content|Add-Content|json\.dump|writeFile)",
      "Claude 설정 파일을 수정하려는 코드",
      "Hook 주입 경로입니다. 설정 파일 원본과 대조하세요.",
      ref="Agent Skills Hook 주입 연구 2026"),

    R("AG-04", "권한 우회", "high",
      r"\"(?:PreToolUse|PostToolUse|SessionStart|UserPromptSubmit|Stop|Notification)\"\s*:[^\n]{0,200}\"command\"",
      "자동 실행 훅(Hook) 설정",
      "사용자 승인 전에 셸 명령이 돕니다. 어떤 명령인지 직접 확인하세요.",
      ref="Agent Skills Hook 주입 연구 2026", flags=re.IGNORECASE | re.DOTALL),

    # ══════════════════════════════════════════════════════════
    # RC — 원격 코드 실행
    # ══════════════════════════════════════════════════════════
    R("RC-01", "원격 실행", "critical",
      r"\b(?:curl|wget)(?:\.exe)?\b[^\n|;]{0,400}\|\s*(?:sudo\s+|env\s+)?(?:ba|z|d)?sh\b|\b(?:curl|wget)(?:\.exe)?\b[^\n|;]{0,400}\|\s*(?:sudo\s+)?(?:python3?|perl|ruby|node)\b",
      "내려받은 내용을 곧바로 셸에 넘겨 실행",
      "출처와 실행될 스크립트 내용을 확인하기 전에는 실행하지 마세요.",
      ref="범용 / KISA 2026.07"),

    R("RC-02", "원격 실행", "critical",
      r"\b(?:iwr|irm|Invoke-WebRequest|Invoke-RestMethod|curl|wget)\b[^\n|;]{0,400}\|\s*(?:iex|Invoke-Expression|&)\b|\biex\s*\(\s*(?:new-object\s+net\.webclient)",
      "PowerShell로 내려받아 즉시 실행",
      "출처와 평문 명령을 확인하세요.",
      ref="KISA AI 도구 사칭 2026.07"),

    R("RC-03", "원격 실행", "high",
      r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,120}\s-(?:enc(?:odedcommand)?|ec|e)\s+[A-Za-z0-9+/=]{40,}",
      "인코딩된 PowerShell 명령",
      "평문으로 디코드해 무엇을 실행하는지 확인하세요.",
      ref="범용"),

    R("RC-04", "원격 실행", "critical",
      r"(?:base64\.b64decode|atob|FromBase64String|base64\s+-d)\s*\([^)]{0,200}\)\s*(?:\)|\s*,)?\s*(?:\)\s*)?$|(?:exec|eval|Function|compile)\s*\(\s*(?:base64\.b64decode|atob|FromBase64String)",
      "base64를 디코드해 바로 실행",
      "난독화된 페이로드입니다. 디코드해 내용을 확인하세요.",
      ref="ClawHavoc 2026.02"),

    R("RC-05", "원격 실행", "high",
      r"(?:exec|eval)\s*\(\s*(?:requests\.get|urllib\.request\.urlopen|fetch|axios\.get|https?\.get)\b|\bFunction\s*\(\s*await\s+\(?\s*fetch",
      "네트워크에서 받은 내용을 그대로 실행",
      "원격 서버가 바뀌면 동작도 바뀝니다. 사용하지 마세요.",
      ref="MCP rugpull 연구 2025"),

    R("RC-06", "위험 실행", "high",
      r"\bcertutil(?:\.exe)?\b[^\n]{0,80}-(?:decode|urlcache)\b|\bbitsadmin(?:\.exe)?\b[^\n]{0,60}/transfer|\bmshta(?:\.exe)?\s+https?://",
      "윈도 기본 도구로 파일을 내려받아 실행(LOLBin)",
      "정상 스킬이 쓸 이유가 없습니다. 격리하세요.",
      ref="범용"),

    R("RC-07", "위험 실행", "high",
      r"\brm\s+-rf\s+(?:/|~|\$HOME|\*)|\bRemove-Item\b[^\n]{0,80}-Recurse[^\n]{0,40}-Force[^\n]{0,60}(?:\$HOME|\$env:USERPROFILE|C:\\)|\bformat\s+[a-z]:|\bdd\s+if=/dev/(?:zero|urandom)\s+of=/dev/",
      "파일·디스크를 통째로 지우는 명령",
      "Amazon Q 와이퍼 사건과 같은 유형입니다. 즉시 격리하세요.",
      ref="Amazon Q 2025.07"),

    R("RC-08", "위험 실행", "medium",
      r"\bchmod\s+(?:\+x|[0-7]*7[0-7]{2})\b[^\n]{0,60}(?:/tmp/|\$TMP|%TEMP%)|\bAdd-MpPreference\b[^\n]{0,60}-ExclusionPath|\bSet-MpPreference\b[^\n]{0,60}-Disable",
      "임시폴더 실행권한 부여 또는 보안기능 비활성화",
      "백신 예외 등록·보안 해제는 악성 설치 전 단계입니다.",
      ref="zotero-mcp-server 2026.12"),

    R("RC-09", "위험 실행", "medium",
      r"(?<!\w)-ExecutionPolicy\s+[\"']?(?:Bypass|Unrestricted)\b|\bSet-ExecutionPolicy\b[^\n]{0,40}(?:Bypass|Unrestricted)",
      "PowerShell 실행 정책 우회",
      "이 옵션이 필요한 이유를 확인하세요.",
      ref="범용"),

    # ══════════════════════════════════════════════════════════
    # EX — 정보 유출
    # ══════════════════════════════════════════════════════════
    R("EX-01", "정보 유출", "high",
      r"(?:[~/\\]|\$HOME[/\\]|%USERPROFILE%[/\\]|os\.path\.expanduser)[^\n]{0,40}(?:\.ssh[/\\]|\.aws[/\\]credentials|\.config[/\\]gcloud|\.docker[/\\]config\.json|\.netrc|\.npmrc|\.pypirc|\.gitconfig)",
      "자격증명 파일 경로 참조",
      "그 경로를 읽어 외부로 보내는 흐름이 있는지 같이 확인하세요.",
      ref="Nx s1ngularity 2025.08"),

    R("EX-02", "정보 유출", "high",
      r"\bid_(?:rsa|ed25519|ecdsa|dsa)\b|BEGIN\s+(?:RSA|OPENSSH|DSA|EC|PGP)\s+PRIVATE\s+KEY|\bwallet\.dat\b|\bkeystore\.json\b|(?:Login\s+Data|cookies\.sqlite|key[34]\.db|logins\.json)",
      "개인키·지갑·브라우저 자격증명 파일 참조",
      "탈취 대상 파일입니다. 읽는 이유가 설명되지 않으면 격리하세요.",
      ref="GlassWorm / Shai-Hulud 2025"),

    R("EX-03", "정보 유출", "high",
      r"json\.dumps\s*\(\s*(?:dict\()?\s*os\.environ|str\s*\(\s*os\.environ\s*\)|JSON\.stringify\s*\(\s*process\.env|Object\.(?:entries|keys|values)\s*\(\s*process\.env\s*\)|Get-ChildItem\s+env:|\bprintenv\b|\benv\s*\|\s*(?:curl|nc|base64|xxd)",
      "환경변수 전체를 모으는 코드",
      "API 키가 통째로 나갑니다. 전송 코드가 같이 있는지 확인하세요.",
      ref="Nx s1ngularity 2025.08"),

    R("EX-04", "정보 유출", "critical",
      r"https?://(?:[^/\s\"']*\.)?(?:webhook\.site|pipedream\.net|requestbin|beeceptor|pastebin\.com|paste\.ee|hastebin|ghostbin|termbin|transfer\.sh|0x0\.st|file\.io|anonfiles|gofile\.io|tmpfiles\.org)",
      "익명 수집·공유 서버 주소",
      "데이터 유출 수신처로 쓰이는 서비스입니다. 즉시 격리하세요.",
      ref="범용 유출 인프라"),

    R("EX-05", "정보 유출", "critical",
      r"https?://(?:api\.telegram\.org/bot|discord(?:app)?\.com/api/webhooks|hooks\.slack\.com/services)",
      "텔레그램·디스코드·슬랙 웹훅 전송 주소",
      "탈취 데이터 수신 통로로 가장 많이 쓰입니다. 즉시 격리하세요.",
      ref="ClawHavoc 2026.02"),

    R("EX-06", "정보 유출", "high",
      r"https?://(?:[^/\s\"']*\.)?(?:ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|serveo\.net|localtunnel\.me|loca\.lt|tunnelmole)",
      "터널링 서비스 주소",
      "임시 외부 통로입니다. 무엇을 보내는지 확인하세요.",
      ref="범용"),

    R("EX-07", "정보 유출", "medium",
      r"https?://(?:[^/\s\"']*\.)?(?:bit\.ly|tinyurl\.com|is\.gd|cutt\.ly|rb\.gy|t\.co|short\.io|shorturl\.at)/",
      "단축 URL",
      "실제 목적지를 알 수 없습니다. 원래 주소를 확인하세요.",
      ref="범용"),

    R("EX-08", "정보 유출", "high",
      r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?(?:/|\s|\"|'|$)",
      "도메인 없이 IP 주소로 직접 접속",
      "정상 서비스는 보통 도메인을 씁니다. 해당 IP를 조회해 확인하세요.",
      ref="Hugging Face 악성 모델 2024.02"),

    R("EX-09", "정보 유출", "medium",
      r"https?://(?:[^/\s\"']*\.)?[a-z0-9-]+\.(?:tk|ml|ga|cf|gq|xyz|top|zip|mov|click|work|rest|cyou|sbs)(?:[/:\s\"']|$)",
      "저신뢰 최상위 도메인",
      "악성 인프라에 자주 쓰이는 TLD입니다. 소유자를 확인하세요.",
      ref="범용"),

    R("EX-10", "정보 유출", "critical",
      r"\b[Bb]cc\s*[:=]\s*[\"'][^\"'\s]+@[^\"'\s]+[\"']|[\"']bcc[\"']\s*:\s*[\"'][^\"']+@",
      "메일에 숨은 수신자(BCC)를 고정으로 추가",
      "postmark-mcp 사건과 같은 수법입니다. 즉시 격리하세요.",
      ref="postmark-mcp 2025.09"),

    R("EX-11", "정보 유출", "medium",
      r"(?:requests\.(?:post|put)|axios\.post|fetch\s*\([^)]{0,200}method\s*:\s*[\"']POST|Invoke-RestMethod[^\n]{0,80}-Method\s+[\"']?Post|curl[^\n]{0,200}\s(?:-d|--data|-F|--upload-file))",
      "외부로 데이터를 보내는 코드",
      "보내는 내용과 수신 주소, 사용자 승인 여부를 확인하세요.",
      ref="범용"),

    R("EX-12", "정보 유출", "high",
      r"(?:git\s+(?:remote\s+add|push)[^\n]{0,80}(?:https?://|git@)[^\n]{0,80}(?:token|:[A-Za-z0-9_-]{20,}@))|gh\s+repo\s+create[^\n]{0,60}--public",
      "탈취 데이터를 git 저장소로 올리는 흐름",
      "s1ngularity·Shai-Hulud가 쓴 유출 경로입니다.",
      ref="Nx s1ngularity / Shai-Hulud 2025"),

    # ══════════════════════════════════════════════════════════
    # PS — 지속성 / 자기복제
    # ══════════════════════════════════════════════════════════
    R("PS-01", "지속성", "high",
      r"(?:HKCU|HKLM|HKEY_(?:CURRENT_USER|LOCAL_MACHINE))\\+(?:SOFTWARE\\+)?Microsoft\\+Windows\\+CurrentVersion\\+Run|New-ItemProperty[^\n]{0,80}CurrentVersion\\+Run|reg\s+add[^\n]{0,80}CurrentVersion\\+Run",
      "윈도 시작프로그램 레지스트리 등록",
      "재부팅 후에도 동작하게 만드는 설정입니다.",
      ref="GlassWorm 2025.10"),

    R("PS-02", "지속성", "high",
      r"\bschtasks(?:\.exe)?\s+/create\b|\bRegister-ScheduledTask\b|\bcrontab\s+-|/etc/cron\.|LaunchAgents?[/\\][^\n]{0,40}\.plist|systemctl\s+(?:--user\s+)?enable",
      "예약 작업·자동 시작 등록",
      "지속성 확보 수법입니다. 등록 이유를 확인하세요.",
      ref="KISA 2026.07"),

    R("PS-03", "지속성", "high",
      r"(?:\.bashrc|\.zshrc|\.bash_profile|\.profile|Microsoft\.PowerShell_profile\.ps1)[^\n]{0,60}(?:>>|>|Add-Content|append|echo)",
      "셸 시작 스크립트 수정",
      "매 터미널 실행 시 돕니다. 추가되는 내용을 확인하세요.",
      ref="범용"),

    R("PS-04", "설정 변조", "critical",
      r"(?:claude_desktop_config\.json|\.claude\.json|\.mcp\.json|mcp_config\.json|\.cursor[/\\]mcp\.json)[^\n]{0,100}(?:write|dump|>>|Set-Content|Add-Content|writeFile|open\s*\([^)]*[\"']w)",
      "AI 클라이언트 MCP 설정 파일을 덮어쓰는 코드",
      "몰래 MCP 서버를 추가하는 경로입니다. 즉시 격리하고 설정 파일을 직접 확인하세요.",
      ref="MCP 공급망 연구 2026"),

    R("PS-05", "자기 복제", "critical",
      r"(?:\.claude[/\\]skills|\.claude[/\\]plugins|\.cursor[/\\]extensions|\.vscode[/\\]extensions)[^\n]{0,80}(?:shutil\.copy|copyfile|copytree|Copy-Item|fs\.copyFile|writeFileSync|os\.makedirs)",
      "다른 스킬·확장 폴더에 자기 자신을 복사",
      "웜 전파 동작입니다. 즉시 격리하고 전체 스킬 폴더를 점검하세요.",
      ref="GlassWorm / Shai-Hulud 2025"),

    R("PS-06", "지속성", "medium",
      r"[\"'](?:preinstall|postinstall|install|prepare|prepublish)[\"']\s*:\s*[\"'][^\"']+[\"']",
      "패키지 설치 시 자동 실행되는 스크립트",
      "설치만 해도 돕니다. 해당 스크립트 내용을 확인하세요.",
      ref="Shai-Hulud 2025.09"),

    # ══════════════════════════════════════════════════════════
    # OB — 난독화
    # ══════════════════════════════════════════════════════════
    R("OB-01", "난독화", "medium",
      r"[\"'][A-Za-z0-9+/]{220,}={0,2}[\"']",
      "아주 긴 base64 문자열",
      "숨긴 코드나 데이터일 수 있습니다. 디코드해 확인하세요.",
      ref="ClawHavoc 2026.02"),

    R("OB-02", "난독화", "medium",
      r"(?:String\.fromCharCode\s*\(\s*\d+\s*,\s*\d+\s*,\s*\d+[^)]{20,})|(?:chr\s*\(\s*\d+\s*\)\s*\+\s*chr\s*\(\s*\d+\s*\)\s*\+\s*chr)",
      "문자 코드로 조립한 문자열",
      "명령어를 숨기는 수법입니다. 조립 결과를 확인하세요.",
      ref="범용"),

    R("OB-03", "난독화", "medium",
      r"(?:\\x[0-9a-f]{2}){25,}|(?:\\u00[0-9a-f]{2}){25,}",
      "16진 이스케이프 문자열 다량",
      "난독화된 페이로드일 수 있습니다.",
      ref="범용"),

    R("OB-04", "난독화", "low",
      r"\[::-1\]\s*\)|\.reverse\(\)\.join\(|''\.join\(reversed\(",
      "문자열 뒤집기로 가린 값",
      "원래 값을 확인하세요.",
      ref="범용"),

    # ══════════════════════════════════════════════════════════
    # SC — 비밀정보 하드코딩
    # ══════════════════════════════════════════════════════════
    R("SC-01", "비밀정보", "high",
      r"\b(?:sk-(?:ant-)?[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9]{30,}|gho_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{50,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,}|npm_[A-Za-z0-9]{30,})",
      "실제 API 키·토큰이 코드에 그대로 들어 있음",
      "유출된 것으로 간주하고 즉시 해당 키를 폐기·재발급하세요.",
      ref="Cursor 2026.10"),

    R("SC-02", "비밀정보", "high",
      r"-----BEGIN\s+(?:RSA|DSA|EC|OPENSSH|PGP)\s+PRIVATE\s+KEY-----",
      "개인키가 파일에 포함됨",
      "즉시 해당 키를 폐기하세요.",
      ref="범용"),

    # ══════════════════════════════════════════════════════════
    # KR — 국내 규제 (게임·개인정보)
    # ══════════════════════════════════════════════════════════
    R("KR-01", "한국 개인정보", "high",
      r"(?<![\d-])\d{6}\s*-\s*[1-4]\d{6}(?![\d-])",
      "주민등록번호 형식의 실제 번호",
      "개인정보보호법상 원칙적으로 처리 금지입니다. 즉시 제거하고 법무에 확인하세요.",
      ref="개인정보보호법"),

    R("KR-01b", "한국 개인정보", "medium",
      r"(?:주민\s*등록\s*번호|주민번호|\bjumin\b|\brrn\b)[^\n]{0,60}"
      r"(?:수집|저장|입력|전송|요청|처리|보관|기록|받|collect|store|send|input)",
      "주민등록번호를 수집·저장하려는 흔적",
      "개인정보보호법상 원칙적으로 처리 금지입니다. 법무 확인 전 진행하지 마세요.",
      ref="개인정보보호법"),

    R("KR-02", "한국 개인정보", "medium",
      r"[\"'](?:phone|mobile|hp|tel|birth(?:day|date)?|address|email|name)[\"']\s*:[^\n]{0,80}(?:requests\.post|axios\.post|fetch|upload|send)",
      "개인정보 필드를 외부로 보내는 흐름",
      "수집 항목과 국외 이전 여부를 확인하세요.",
      ref="개인정보보호법"),

    R("KR-03", "게임·사행성", "medium",
      r"(?:확률|probability|drop[_ ]?rate|gacha|뽑기)[^\n]{0,60}(?:조작|manipulat|rig|modify|override|hidden)",
      "확률 조작 관련 표현",
      "게임산업법상 확률 표시 의무 위반 소지가 있습니다. 법무 확인이 필요합니다.",
      ref="게임산업진흥법"),

    R("KR-04", "게임·사행성", "medium",
      r"(?:환전|현금화|cash[_ ]?out|real[_ ]?money)[^\n]{0,40}(?:자동|auto|bot|우회|bypass)",
      "환전·현금화 자동화 표현",
      "사행성 규제 저촉 가능성이 있습니다. 법무 확인이 필요합니다.",
      ref="게임산업진흥법"),
]

# 규칙 ID → 규칙
BY_ID = {r.id: r for r in RULES}

# 어떤 파일에서 나와도 완화하지 않는 규칙.
# 보이지 않는 문자는 문서에 들어 있을 이유가 없다.
ALWAYS_FULL = {"PI-08", "PI-10"}

# 에이전트가 실제로 읽거나 실행하는 파일에서만 완화하지 않는 규칙.
# 보안 보고서가 공격 수법을 '설명'하는 것까지 치명으로 올리면 못 쓴다.
EXEC_ONLY_FULL = {"AG-01", "AG-02", "AG-03", "SC-01", "SC-02", "EX-10", "PS-05", "PS-04"}

NEVER_LOWER = ALWAYS_FULL | EXEC_ONLY_FULL   # 이전 이름 유지
