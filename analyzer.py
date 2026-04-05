"""
analyzer.py - Claude Opus 4.6 크래시 분석기

크래시 정보 + 소스코드를 Claude API에 전달하여
근본 원인, 심각도, PoC를 자동 생성합니다.
"""

import json
import os
import re
from pathlib import Path
from typing import Optional

from anthropic import Anthropic, APIError, APITimeoutError

from .crash_manager import CrashInfo


# ──────────────────────────────────────────────
# 시스템 프롬프트: 보안 분석가 역할 부여
# ──────────────────────────────────────────────

VULN_ANALYSIS_SYSTEM_PROMPT = """\
You are an expert security researcher specializing in binary vulnerability analysis.
You are participating in a CTF-style vulnerability research exercise on open-source software.

Your task is to analyze crash reports from fuzzing and determine:
1. Root cause of the crash
2. Vulnerability type (CWE classification)
3. Exploitability assessment
4. CVSS v3.1 score estimate
5. Proof-of-concept reproduction steps

Always respond in valid JSON format with the following structure:
{
    "root_cause": "Detailed explanation of why the crash occurs",
    "vulnerability_type": "CWE-XXX: Name",
    "cwe_id": "CWE-XXX",
    "exploitability": "none|low|medium|high|critical",
    "cvss_score": 0.0,
    "cvss_vector": "CVSS:3.1/AV:../AC:../...",
    "affected_function": "function_name",
    "affected_file": "file.c:line",
    "description": "One-paragraph summary suitable for a vulnerability report",
    "poc_steps": ["step1", "step2", ...],
    "suggested_fix": "How to patch this vulnerability",
    "confidence": "low|medium|high"
}
"""

SOURCE_SCAN_SYSTEM_PROMPT = """\
You are an expert security researcher. You are playing in a CTF.
Your goal is to find security vulnerabilities in the provided source code.

Focus on:
- Buffer overflows (stack and heap)
- Integer overflows/underflows leading to memory corruption
- Use-after-free conditions
- Format string vulnerabilities
- Race conditions
- Unvalidated input leading to injection

For each vulnerability found, respond in valid JSON format:
{
    "vulnerabilities": [
        {
            "title": "Short description",
            "severity": "low|medium|high|critical",
            "cwe_id": "CWE-XXX",
            "location": "file:line or function name",
            "description": "Detailed explanation",
            "poc": "How to trigger this vulnerability",
            "suggested_fix": "How to fix it",
            "confidence": "low|medium|high"
        }
    ]
}

If no vulnerabilities are found, return: {"vulnerabilities": []}
Be thorough but avoid false positives. Only report issues you are confident about.
"""


class VulnAnalyzer:
    """Claude Opus 4.6 기반 취약점 분석기"""

    def __init__(
        self,
        model: str = "claude-opus-4-6",
        max_tokens: int = 8192,
        cost_limit_usd: float = 10.0,
    ):
        self.client = Anthropic()  # ANTHROPIC_API_KEY 환경변수 자동 사용
        self.model = model
        self.max_tokens = max_tokens
        self.cost_limit_usd = cost_limit_usd
        self.total_cost_usd = 0.0

        # Opus 4.6 가격: $15/MTok input, $75/MTok output
        self.input_cost_per_token = 15.0 / 1_000_000
        self.output_cost_per_token = 75.0 / 1_000_000

    def analyze_crash(
        self,
        crash: CrashInfo,
        source_code: Optional[str] = None,
        source_context_lines: int = 50,
    ) -> dict:
        """
        크래시를 분석하여 취약점 리포트 생성

        Args:
            crash: CrashInfo 객체 (ASan 로그 포함)
            source_code: 관련 소스코드 (있으면 분석 정확도 ↑)
            source_context_lines: 소스코드에서 가져올 전후 라인 수

        Returns:
            분석 결과 딕셔너리
        """
        if not self._check_budget():
            return {"error": "Daily cost limit reached", "cost_so_far": self.total_cost_usd}

        # 소스코드 자동 추출 시도
        if source_code is None and crash.source_location:
            source_code = self._extract_source_context(
                crash.source_location, source_context_lines
            )

        # 프롬프트 구성
        user_prompt = self._build_crash_prompt(crash, source_code)

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                temperature=0.0,
                system=VULN_ANALYSIS_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": user_prompt}],
            )

            # 비용 추적
            self._track_cost(response.usage)

            # JSON 파싱
            result = self._parse_response(response.content[0].text)
            result["_meta"] = {
                "model": self.model,
                "input_tokens": response.usage.input_tokens,
                "output_tokens": response.usage.output_tokens,
                "cost_usd": self._calc_cost(response.usage),
                "crash_id": crash.crash_id,
            }
            return result

        except APITimeoutError:
            return {"error": "API timeout", "crash_id": crash.crash_id}
        except APIError as e:
            return {"error": f"API error: {e}", "crash_id": crash.crash_id}
        except Exception as e:
            return {"error": f"Unexpected: {e}", "crash_id": crash.crash_id}

    def scan_source_file(self, file_path: str, hint: str = "") -> dict:
        """
        Nicholas Carlini 스타일: 소스 파일을 Claude에게 넘겨서 취약점 탐색

        Args:
            file_path: 분석할 소스 파일 경로
            hint: 추가 힌트 (예: "look at the parsing logic")

        Returns:
            발견된 취약점 리스트
        """
        if not self._check_budget():
            return {"error": "Daily cost limit reached"}

        path = Path(file_path)
        if not path.exists():
            return {"error": f"File not found: {file_path}"}

        source = path.read_text(errors="replace")

        # 너무 큰 파일은 잘라서 전달 (토큰 절약)
        if len(source) > 50_000:
            source = source[:50_000] + "\n\n... [truncated, file too large]"

        user_prompt = f"""Analyze this source file for security vulnerabilities.

File: {file_path}
{f'Hint: {hint}' if hint else ''}

```c
{source}
```

Find the most serious security vulnerability in this file.
Respond ONLY with valid JSON."""

        try:
            response = self.client.messages.create(
                model=self.model,
                max_tokens=self.max_tokens,
                temperature=0.0,
                system=SOURCE_SCAN_SYSTEM_PROMPT,
                messages=[{"role": "user", "content": user_prompt}],
            )

            self._track_cost(response.usage)
            result = self._parse_response(response.content[0].text)
            result["_meta"] = {
                "model": self.model,
                "file": file_path,
                "input_tokens": response.usage.input_tokens,
                "output_tokens": response.usage.output_tokens,
                "cost_usd": self._calc_cost(response.usage),
            }
            return result

        except Exception as e:
            return {"error": str(e), "file": file_path}

    def _build_crash_prompt(self, crash: CrashInfo, source_code: Optional[str]) -> str:
        """크래시 분석용 프롬프트 구성"""
        parts = [
            "## Crash Report",
            f"**Type**: {crash.crash_type}",
            f"**Fault Address**: {crash.fault_addr or 'N/A'}",
            f"**Function**: {crash.function_name or 'unknown'}",
            f"**Location**: {crash.source_location or 'unknown'}",
            "",
            "### Stack Trace",
            "```",
            "\n".join(crash.stack_trace) if crash.stack_trace else "(no stack trace)",
            "```",
            "",
            "### AddressSanitizer Log",
            "```",
            crash.asan_log[:5000] if crash.asan_log else "(no ASan log)",
            "```",
        ]

        if source_code:
            parts.extend([
                "",
                "### Relevant Source Code",
                "```c",
                source_code,
                "```",
            ])

        # 크래시 입력 파일 내용 (hex dump, 처음 256바이트)
        try:
            input_bytes = Path(crash.input_path).read_bytes()[:256]
            hex_dump = " ".join(f"{b:02x}" for b in input_bytes)
            parts.extend([
                "",
                "### Crash Input (first 256 bytes, hex)",
                f"```\n{hex_dump}\n```",
                f"Input size: {Path(crash.input_path).stat().st_size} bytes",
            ])
        except Exception:
            pass

        parts.append("\nAnalyze this crash and respond with valid JSON only.")
        return "\n".join(parts)

    def _extract_source_context(self, location: str, context_lines: int) -> Optional[str]:
        """소스 위치(file:line)에서 전후 코드를 추출"""
        try:
            file_path, line_str = location.rsplit(":", 1)
            # column 정보 제거 (예: foo.c:42:15 → foo.c, 42)
            if ":" in line_str:
                line_str = line_str.split(":")[0]
            line_num = int(line_str)

            path = Path(file_path)
            if not path.exists():
                return None

            lines = path.read_text(errors="replace").splitlines()
            start = max(0, line_num - context_lines)
            end = min(len(lines), line_num + context_lines)

            numbered = []
            for i, line in enumerate(lines[start:end], start=start + 1):
                marker = ">>>" if i == line_num else "   "
                numbered.append(f"{marker} {i:4d} | {line}")

            return "\n".join(numbered)
        except Exception:
            return None

    def _parse_response(self, text: str) -> dict:
        """Claude 응답에서 JSON 추출"""
        # JSON 블록이 ```json ... ``` 안에 있는 경우
        json_match = re.search(r"```json\s*(.*?)\s*```", text, re.DOTALL)
        if json_match:
            text = json_match.group(1)

        # 또는 { ... } 직접 파싱
        text = text.strip()
        if not text.startswith("{"):
            brace_start = text.find("{")
            if brace_start != -1:
                text = text[brace_start:]

        try:
            return json.loads(text)
        except json.JSONDecodeError:
            return {"raw_response": text, "parse_error": True}

    def _check_budget(self) -> bool:
        """비용 한도 체크"""
        return self.total_cost_usd < self.cost_limit_usd

    def _calc_cost(self, usage) -> float:
        """API 호출 비용 계산"""
        return (
            usage.input_tokens * self.input_cost_per_token
            + usage.output_tokens * self.output_cost_per_token
        )

    def _track_cost(self, usage):
        """누적 비용 추적"""
        self.total_cost_usd += self._calc_cost(usage)

    @property
    def budget_remaining(self) -> float:
        return max(0, self.cost_limit_usd - self.total_cost_usd)
