"""
crash_manager.py - 크래시 수집/중복제거/분류

AFL++ 출력 디렉토리에서 크래시를 수집하고,
ASan 로그를 파싱하여 중복을 제거한 뒤 분석 큐에 전달합니다.
"""

import hashlib
import json
import re
import subprocess
from dataclasses import dataclass, field, asdict
from datetime import datetime
from pathlib import Path
from typing import Optional


@dataclass
class CrashInfo:
    """단일 크래시 정보"""
    crash_id: str
    input_path: str
    crash_type: str  # heap-buffer-overflow, stack-overflow, use-after-free, etc.
    fault_addr: Optional[str] = None
    stack_trace: list[str] = field(default_factory=list)
    asan_log: str = ""
    source_location: Optional[str] = None  # file:line
    function_name: Optional[str] = None
    severity: str = "unknown"  # low/medium/high/critical
    timestamp: str = field(default_factory=lambda: datetime.now().isoformat())
    analysis_result: Optional[dict] = None

    def to_dict(self) -> dict:
        return asdict(self)


class CrashManager:
    """크래시 수집, 중복제거, 분류를 담당"""

    # ASan 에러 타입 → 심각도 초기 매핑
    SEVERITY_MAP = {
        "heap-buffer-overflow": "high",
        "heap-use-after-free": "critical",
        "stack-buffer-overflow": "high",
        "stack-use-after-return": "high",
        "use-after-poison": "medium",
        "global-buffer-overflow": "high",
        "double-free": "critical",
        "alloc-dealloc-mismatch": "medium",
        "memcpy-param-overlap": "medium",
        "SEGV": "high",
        "undefined-behavior": "medium",
    }

    def __init__(self, output_dir: str, target_binary: str):
        self.output_dir = Path(output_dir)
        self.target_binary = target_binary
        self.crashes_dir = self.output_dir / "crashes"
        self.processed_dir = self.output_dir / "processed"
        self.processed_dir.mkdir(parents=True, exist_ok=True)

        # 중복 제거용: stack trace hash → CrashInfo
        self.seen_hashes: dict[str, CrashInfo] = {}
        self.crash_queue: list[CrashInfo] = []

    def collect_crashes(self) -> list[CrashInfo]:
        """AFL++ crashes 디렉토리에서 새로운 크래시를 수집"""
        if not self.crashes_dir.exists():
            return []

        new_crashes = []
        for crash_file in sorted(self.crashes_dir.glob("id:*")):
            # 이미 처리한 파일은 스킵
            processed_marker = self.processed_dir / crash_file.name
            if processed_marker.exists():
                continue

            crash_info = self._reproduce_and_parse(crash_file)
            if crash_info and not self._is_duplicate(crash_info):
                new_crashes.append(crash_info)
                self.crash_queue.append(crash_info)
                self.seen_hashes[self._stack_hash(crash_info)] = crash_info

            # 처리 완료 마커
            processed_marker.touch()

        return new_crashes

    def _reproduce_and_parse(self, crash_input: Path) -> Optional[CrashInfo]:
        """크래시를 재현하고 ASan 출력을 파싱"""
        try:
            result = subprocess.run(
                [self.target_binary, str(crash_input)],
                capture_output=True,
                text=True,
                timeout=10,
                env={
                    "ASAN_OPTIONS": "detect_leaks=0:print_stacktrace=1:symbolize=1",
                    "PATH": "/usr/bin:/usr/local/bin",
                },
            )
            asan_output = result.stderr
        except subprocess.TimeoutExpired:
            return CrashInfo(
                crash_id=self._generate_id(crash_input),
                input_path=str(crash_input),
                crash_type="timeout",
                asan_log="Process timed out after 10s",
                severity="low",
            )
        except Exception as e:
            return None

        if not asan_output:
            return None

        return self._parse_asan_output(crash_input, asan_output)

    def _parse_asan_output(self, crash_input: Path, asan_log: str) -> Optional[CrashInfo]:
        """ASan 로그를 파싱하여 CrashInfo 생성"""
        crash_type = "unknown"
        fault_addr = None
        stack_frames = []
        source_loc = None
        func_name = None

        # 에러 타입 추출
        # 예: "ERROR: AddressSanitizer: heap-buffer-overflow on address 0x..."
        type_match = re.search(
            r"AddressSanitizer:\s+([\w-]+)\s+on\s+address\s+(0x[\da-f]+)",
            asan_log,
        )
        if type_match:
            crash_type = type_match.group(1)
            fault_addr = type_match.group(2)
        else:
            # UBSan 또는 기타 에러
            ubsan_match = re.search(r"runtime error:\s+(.+)", asan_log)
            if ubsan_match:
                crash_type = "undefined-behavior"
            elif "SEGV" in asan_log:
                crash_type = "SEGV"
                segv_match = re.search(r"on\s+unknown\s+address\s+(0x[\da-f]+)", asan_log)
                if segv_match:
                    fault_addr = segv_match.group(1)

        # 스택 트레이스 추출
        # 예: "    #0 0x55a3b2 in vulnerable_func /src/foo.c:42:15"
        for m in re.finditer(
            r"#(\d+)\s+(0x[\da-f]+)\s+in\s+(\S+)\s+(\S+:\d+)", asan_log
        ):
            frame = f"#{m.group(1)} {m.group(3)} at {m.group(4)}"
            stack_frames.append(frame)
            if m.group(1) == "0":
                func_name = m.group(3)
                source_loc = m.group(4)

        severity = self.SEVERITY_MAP.get(crash_type, "medium")

        return CrashInfo(
            crash_id=self._generate_id(crash_input),
            input_path=str(crash_input),
            crash_type=crash_type,
            fault_addr=fault_addr,
            stack_trace=stack_frames,
            asan_log=asan_log,
            source_location=source_loc,
            function_name=func_name,
            severity=severity,
        )

    def _is_duplicate(self, crash: CrashInfo) -> bool:
        """스택 트레이스 기반 중복 확인"""
        h = self._stack_hash(crash)
        return h in self.seen_hashes

    def _stack_hash(self, crash: CrashInfo) -> str:
        """상위 3개 스택 프레임으로 해시 생성 (중복 제거용)"""
        key = f"{crash.crash_type}:" + "|".join(crash.stack_trace[:3])
        return hashlib.sha256(key.encode()).hexdigest()[:16]

    def _generate_id(self, path: Path) -> str:
        """크래시 입력 파일에서 고유 ID 생성"""
        content = path.read_bytes()
        return hashlib.sha256(content).hexdigest()[:12]

    def get_pending_crashes(self) -> list[CrashInfo]:
        """분석 대기 중인 크래시 목록"""
        return [c for c in self.crash_queue if c.analysis_result is None]

    def save_state(self, path: str):
        """현재 상태를 JSON으로 저장"""
        state = {
            "seen_hashes": {k: v.to_dict() for k, v in self.seen_hashes.items()},
            "total_crashes": len(self.seen_hashes),
            "pending": len(self.get_pending_crashes()),
        }
        Path(path).write_text(json.dumps(state, indent=2, ensure_ascii=False))

    def summary(self) -> dict:
        """크래시 통계 요약"""
        by_type: dict[str, int] = {}
        by_severity: dict[str, int] = {}
        for crash in self.seen_hashes.values():
            by_type[crash.crash_type] = by_type.get(crash.crash_type, 0) + 1
            by_severity[crash.severity] = by_severity.get(crash.severity, 0) + 1
        return {
            "total_unique": len(self.seen_hashes),
            "pending_analysis": len(self.get_pending_crashes()),
            "by_type": by_type,
            "by_severity": by_severity,
        }
