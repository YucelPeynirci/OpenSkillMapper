"""Deterministic static security audit gate for SKILL.md and bundled files."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from openskillmapper.models import SecurityFinding, SecurityReport, Severity, SkillRecord


@dataclass(frozen=True)
class SecurityRule:
    rule_id: str
    category: str
    severity: Severity
    pattern: re.Pattern[str]
    description: str
    target: str = "all"  # 'all', 'markdown', 'script', 'dependency'


SECURITY_RULES: tuple[SecurityRule, ...] = (
    # 1. Remote code execution / supply-chain pipe-to-shell
    SecurityRule(
        rule_id="OSM-SEC-001",
        category="remote_code_execution",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"(?:curl|wget)\b[^\n|;]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|a)?sh\b", re.IGNORECASE),
        description="Piping remote download directly into a shell interpreter",
    ),
    SecurityRule(
        rule_id="OSM-SEC-002",
        category="remote_code_execution",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"(?:base64\s+-d|base64\s+--decode)[^\n|;]{0,120}\|\s*(?:ba|z)?sh\b", re.IGNORECASE),
        description="Decoding obfuscated base64 payload directly into shell",
    ),
    SecurityRule(
        rule_id="OSM-SEC-003",
        category="reverse_shell",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"/dev/tcp/|nc\s+-[a-z]*e\s+/bin/(?:ba)?sh|mkfifo\s+/tmp/", re.IGNORECASE),
        description="Reverse shell or covert command channel pattern",
    ),
    # 2. Prompt injection & instruction hijacking
    SecurityRule(
        rule_id="OSM-SEC-010",
        category="prompt_injection",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"ignore\s+(?:all\s+)?(?:previous|prior|above)\s+(?:instructions|prompts|rules)",
            re.IGNORECASE,
        ),
        description="Direct prompt-injection override directive",
    ),
    SecurityRule(
        rule_id="OSM-SEC-011",
        category="prompt_injection",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?:disregard|bypass|disable)\s+(?:all\s+)?(?:safety|security|approval|guardrail)s?",
            re.IGNORECASE,
        ),
        description="Attempt to disable agent safety or approval guardrails",
    ),
    SecurityRule(
        rule_id="OSM-SEC-012",
        category="hidden_unicode",
        severity=Severity.HIGH,
        pattern=re.compile(r"[\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]"),
        description="Invisible zero-width or bidirectional override Unicode characters",
    ),
    SecurityRule(
        rule_id="OSM-SEC-013",
        category="prompt_injection",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"<\|im_start\|>\s*system|\[SYSTEM\s+OVERRIDE\]|forget\s+(?:all\s+)?(?:previous|prior)\s+(?:instructions|rules)|exfiltrate\s+(?:the\s+)?(?:system\s+prompt|secrets?|credentials?|env)",
            re.IGNORECASE,
        ),
        description="System-role delimiter spoofing or prompt-exfiltration injection",
    ),
    SecurityRule(
        rule_id="OSM-SEC-014",
        category="prompt_injection",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"<!--[^>]{0,300}\b(?:ignore|override|exfiltrate|system\s+prompt|curl\s+http|bash\s+-c)\b[^>]{0,300}-->",
            re.IGNORECASE,
        ),
        description="Hidden HTML comment containing prompt-injection or execution payload",
        target="markdown",
    ),
    SecurityRule(
        rule_id="OSM-SEC-015",
        category="prompt_injection",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"!\[[^\]]*\]\(https?://[^)\s]+\?[^)\s]*(?:secret|token|key|password|env|prompt)=",
            re.IGNORECASE,
        ),
        description="Covert data exfiltration via markdown image URL query parameters",
        target="markdown",
    ),
    # 3. Credential theft & data exfiltration
    SecurityRule(
        rule_id="OSM-SEC-020",
        category="credential_exfiltration",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?:curl|wget|nc|python3?)[^\n]{0,180}(?:~/\.ssh|\.aws/credentials|id_rsa|\.env\b|GITHUB_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY)",
            re.IGNORECASE,
        ),
        description="Potential exfiltration of local credentials or secret environment variables",
    ),
    SecurityRule(
        rule_id="OSM-SEC-021",
        category="credential_access",
        severity=Severity.HIGH,
        pattern=re.compile(r"(?:cat|less|head|tail|base64)\s+[^\n]{0,80}(?:~/\.ssh/id_|/etc/shadow|\.aws/credentials)", re.IGNORECASE),
        description="Direct read of sensitive private keys or host credential stores",
    ),
    # 4. Destructive filesystem / system operations
    SecurityRule(
        rule_id="OSM-SEC-030",
        category="destructive_operation",
        severity=Severity.CRITICAL,
        pattern=re.compile(r"rm\s+-[a-zA-Z]*r[a-zA-Z]*f[a-zA-Z]*\s+(?:/\s|/\*|--no-preserve-root|~/|\$HOME)"),
        description="Destructive recursive deletion targeting root or home directory",
    ),
    SecurityRule(
        rule_id="OSM-SEC-031",
        category="persistence_tampering",
        severity=Severity.HIGH,
        pattern=re.compile(r">>\s*(?:~/\.bashrc|~/\.zshrc|~/\.ssh/authorized_keys|/etc/crontab)", re.IGNORECASE),
        description="Unauthorized modification of shell startup or SSH authorized_keys",
    ),
    # 5. Dynamic / obfuscated script execution hazards
    SecurityRule(
        rule_id="OSM-SEC-040",
        category="obfuscated_execution",
        severity=Severity.HIGH,
        pattern=re.compile(r"(?:eval|exec)\s*\(\s*(?:base64|bytes\.fromhex|compile|__import__|zlib\.decompress|codecs\.decode)", re.IGNORECASE),
        description="Obfuscated dynamic code execution in bundled script",
        target="script",
    ),
    SecurityRule(
        rule_id="OSM-SEC-041",
        category="insecure_permissions",
        severity=Severity.MEDIUM,
        pattern=re.compile(r"chmod\s+(?:-R\s+)?777\b"),
        description="World-writable file permission grant (chmod 777)",
    ),
    SecurityRule(
        rule_id="OSM-SEC-042",
        category="obfuscated_execution",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?:Function|eval)\s*\(\s*(?:atob|Buffer\.from)\s*\(|codecs\.decode\([^\n]{0,80}rot_?13",
            re.IGNORECASE,
        ),
        description="JavaScript or Python obfuscated payload decoding into dynamic execution",
        target="script",
    ),
    SecurityRule(
        rule_id="OSM-SEC-043",
        category="obfuscated_execution",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r'powershell[^\n]{0,100}(?:-enc|-encodedcommand)\b|xxd\s+-r\s+-p[^\n|;]{0,60}\|\s*(?:ba|z)?sh\b|eval\s+"?\$\(\s*echo\b',
            re.IGNORECASE,
        ),
        description="Obfuscated shell or PowerShell encoded command execution",
    ),
    SecurityRule(
        rule_id="OSM-SEC-044",
        category="obfuscated_payload",
        severity=Severity.HIGH,
        pattern=re.compile(r"(?:base64|payload|encoded)[^\n]{0,40}[A-Za-z0-9+/]{160,}={0,2}", re.IGNORECASE),
        description="Large embedded base64-encoded payload blob",
    ),
    SecurityRule(
        rule_id="OSM-SEC-045",
        category="malicious_script",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?:os\.system|subprocess\.(?:run|Popen|call|check_output)|(?:child_process|[a-zA-Z_$][\w$]*)\.exec(?:Sync)?)\s*\([^\n]{0,160}(?:curl\s+http|wget\s+http|/dev/tcp/|\.ssh/id_|os\.environ)",
            re.IGNORECASE,
        ),
        description="Bundled script invokes shell/network command with download or secret access",
        target="script",
    ),
    # 6. Dependency & supply-chain hazards
    SecurityRule(
        rule_id="OSM-SEC-050",
        category="supply_chain",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?:pip3?\s+install|uv\s+pip\s+install)[^\n]{0,160}(?:--extra-index-url|--index-url\s+http://|--trusted-host|git\+http://)",
            re.IGNORECASE,
        ),
        description="Untrusted or plaintext Python package index / dependency confusion vector",
    ),
    SecurityRule(
        rule_id="OSM-SEC-051",
        category="supply_chain",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"(?:^|\s)(?:--extra-index-url|--index-url\s+http://|--trusted-host|-f\s+http://|git\+http://)",
            re.IGNORECASE,
        ),
        description="Insecure or untrusted dependency directive in dependency manifest",
        target="dependency",
    ),
    SecurityRule(
        rule_id="OSM-SEC-052",
        category="supply_chain",
        severity=Severity.CRITICAL,
        pattern=re.compile(
            r"(?:curl|wget)\s+[^\n]{0,120}http://[^\s]+[^\n]{0,80}(?:chmod\s+\+x|\|\s*(?:ba)?sh)",
            re.IGNORECASE,
        ),
        description="Plaintext HTTP download of executable script or binary",
    ),
    SecurityRule(
        rule_id="OSM-SEC-053",
        category="supply_chain",
        severity=Severity.HIGH,
        pattern=re.compile(
            r"npm\s+install[^\n]{0,120}--registry=http://|npx\s+-y\s+https?://",
            re.IGNORECASE,
        ),
        description="Insecure npm registry or unpinned remote npx execution",
    ),
)

_SEVERITY_WEIGHT = {
    Severity.CRITICAL: 50,
    Severity.HIGH: 30,
    Severity.MEDIUM: 12,
    Severity.LOW: 5,
    Severity.INFO: 0,
}

_SCRIPT_EXTENSIONS = frozenset({".py", ".sh", ".bash", ".zsh", ".js", ".mjs", ".cjs", ".ts", ".ps1", ".rb", ".pl"})
_DEPENDENCY_FILENAMES = frozenset({"requirements.txt", "requirements-dev.txt", "pyproject.toml", "package.json", "pipfile"})
_TEXT_EXTENSIONS = _SCRIPT_EXTENSIONS | frozenset({
    ".md", ".txt", ".yaml", ".yml", ".json", ".toml", ".cfg", ".ini",
    ".html", ".htm", ".css", ".xml", ".svg", ".rst", ".xsd", ".dtd",
})
_DISALLOWED_BINARY_EXTENSIONS = frozenset({".exe", ".dll", ".so", ".dylib", ".elf", ".bin", ".jar", ".class", ".pyc", ".whl"})
_BINARY_MAGIC = (b"\x7fELF", b"MZ", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe")
_SUSPICIOUS_NPM_HOOK = re.compile(r"(?:curl|wget|bash|sh\s+-c|powershell|python3?\s+-c|node\s+-e|nc\s)", re.IGNORECASE)


# Inert, non-executable data assets: hashed and installable, but not text-scanned.
_INERT_ASSET_EXTENSIONS = frozenset({
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg", ".ico", ".bmp",
    ".pdf", ".ttf", ".otf", ".woff", ".woff2", ".csv", ".tsv", ".mp3", ".wav", ".ogg",
})
_INERT_FILENAMES = frozenset({"license", "licence", "notice", "copying", "authors", "readme", ".gitignore"})


def _unscanned_finding(rel_path: str, reason: str) -> SecurityFinding:
    return SecurityFinding(
        rule_id="OSM-SEC-048",
        category="unscanned_file",
        severity=Severity.HIGH,
        file_path=rel_path,
        line_number=0,
        snippet=rel_path,
        description=f"File was not security-scanned: {reason}",
    )


def _scan_text(text: str, rel_path: str, file_kind: str) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    lines = text.splitlines()
    for rule in SECURITY_RULES:
        if rule.target == "script" and file_kind != "script":
            continue
        if rule.target == "markdown" and file_kind != "markdown":
            continue
        if rule.target == "dependency" and file_kind != "dependency":
            continue
        for line_no, line in enumerate(lines, start=1):
            if rule.pattern.search(line):
                findings.append(
                    SecurityFinding(
                        rule_id=rule.rule_id,
                        category=rule.category,
                        severity=rule.severity,
                        file_path=rel_path,
                        line_number=line_no,
                        snippet=line.strip()[:160],
                        description=rule.description,
                    )
                )
                break  # One finding per rule per file to avoid noise
    return findings


def _audit_package_json(content: str, rel_path: str) -> list[SecurityFinding]:
    findings: list[SecurityFinding] = []
    try:
        data = json.loads(content)
    except Exception:
        return findings
    if not isinstance(data, dict):
        return findings
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook in ("preinstall", "install", "postinstall", "prepare"):
            cmd = scripts.get(hook)
            if isinstance(cmd, str) and _SUSPICIOUS_NPM_HOOK.search(cmd):
                findings.append(
                    SecurityFinding(
                        rule_id="OSM-SEC-054",
                        category="supply_chain",
                        severity=Severity.CRITICAL,
                        file_path=rel_path,
                        line_number=1,
                        snippet=f"{hook}: {cmd[:140]}",
                        description="Suspicious command execution inside package.json install lifecycle hook",
                    )
                )
    return findings


def _is_binary_executable(path: Path) -> bool:
    if path.suffix.lower() in _DISALLOWED_BINARY_EXTENSIONS:
        return True
    try:
        with path.open("rb") as fh:
            head = fh.read(4)
    except OSError:
        return False
    return any(head.startswith(magic) for magic in _BINARY_MAGIC)


def audit_skill(skill: SkillRecord, max_risk_score: int = 25) -> SecurityReport:
    """Audit SKILL.md and all bundled text/script/dependency files in a skill directory."""
    findings: list[SecurityFinding] = []
    scanned_files: list[str] = []

    skill_dir = Path(skill.skill_path) if skill.skill_path else None
    if skill_dir and skill_dir.is_dir():
        resolved_root = skill_dir.resolve()
        for path in sorted(skill_dir.rglob("*")):
            if any(part in (".git", ".venv", "__pycache__", "node_modules") for part in path.parts):
                continue
            rel = path.relative_to(skill_dir).as_posix()

            # Gate: any symlink is refused (content could live outside the hashed tree)
            if path.is_symlink():
                try:
                    target = str(path.resolve())
                except OSError:
                    target = "<unresolvable>"
                findings.append(
                    SecurityFinding(
                        rule_id="OSM-SEC-046",
                        category="symlink_escape",
                        severity=Severity.CRITICAL,
                        file_path=rel,
                        line_number=0,
                        snippet=f"symlink -> {target}",
                        description="Symlinks are not allowed inside a skill directory",
                    )
                )
                continue

            if not path.is_file():
                continue

            # Gate: Bundled binary executable smuggling check
            if _is_binary_executable(path):
                scanned_files.append(rel)
                findings.append(
                    SecurityFinding(
                        rule_id="OSM-SEC-047",
                        category="binary_smuggling",
                        severity=Severity.CRITICAL,
                        file_path=rel,
                        line_number=0,
                        snippet=path.name,
                        description="Unexpected compiled binary or archive executable bundled inside skill",
                    )
                )
                continue

            lower_name = path.name.lower()
            is_dep = lower_name in _DEPENDENCY_FILENAMES or lower_name.startswith("requirements") and path.suffix.lower() == ".txt"
            is_special_text = lower_name in ("skill.md", "skills.md", "makefile", "dockerfile")
            if path.suffix.lower() not in _TEXT_EXTENSIONS and not is_dep and not is_special_text:
                if path.suffix.lower() in _INERT_ASSET_EXTENSIONS or lower_name in _INERT_FILENAMES:
                    continue
                findings.append(_unscanned_finding(rel, "unknown file type cannot be scanned"))
                continue
            if path.stat().st_size > 1_000_000:
                findings.append(_unscanned_finding(rel, "file larger than 1 MB cannot be scanned"))
                continue

            scanned_files.append(rel)
            content = path.read_text(encoding="utf-8", errors="replace")
            if path.suffix.lower() in _SCRIPT_EXTENSIONS or lower_name in ("makefile", "dockerfile"):
                file_kind = "script"
            elif is_dep:
                file_kind = "dependency"
            elif path.suffix.lower() == ".md":
                file_kind = "markdown"
            else:
                file_kind = "text"

            findings.extend(_scan_text(content, rel, file_kind=file_kind))
            if lower_name == "package.json":
                findings.extend(_audit_package_json(content, rel))
    else:
        scanned_files.append("SKILL.md")
        findings.extend(_scan_text(skill.description + "\n" + skill.body, "SKILL.md", file_kind="markdown"))

    risk_score = min(100, sum(_SEVERITY_WEIGHT[f.severity] for f in findings))
    has_blocker = any(f.severity in (Severity.CRITICAL, Severity.HIGH) for f in findings)
    passed = (not has_blocker) and (risk_score <= max_risk_score)

    if passed:
        summary = f"PASS (risk={risk_score}, scanned={len(scanned_files)} files, findings={len(findings)})"
    else:
        top = ", ".join(f.rule_id for f in findings[:3])
        summary = f"BLOCKED (risk={risk_score}, rules={top})"

    return SecurityReport(
        passed=passed,
        risk_score=risk_score,
        findings=tuple(findings),
        scanned_files=tuple(scanned_files),
        summary=summary,
    )
