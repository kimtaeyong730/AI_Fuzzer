"""
fuzzer.py - AFL++ 퍼징 오케스트레이터

AFL++ 프로세스를 관리하고, 크래시 발생 시
자동으로 분석 파이프라인을 트리거합니다.
"""

import argparse
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from datetime import datetime
from pathlib import Path

import yaml
from rich.console import Console
from rich.live import Live
from rich.table import Table
from rich.panel import Panel

from .crash_manager import CrashManager
from .analyzer import VulnAnalyzer
from .reporter import ReportGenerator

console = Console()


class FuzzOrchestrator:
    """AFL++ 퍼징 + 자동 분석 오케스트레이터"""

    def __init__(self, config_path: str = "configs/targets.yaml"):
        with open(config_path) as f:
            self.config = yaml.safe_load(f)

        self.afl_process = None
        self.running = False

    def run(self, target_name: str, duration: int = 3600, auto_analyze: bool = True):
        """
        퍼징 실행 + 크래시 자동 분석

        Args:
            target_name: targets.yaml에 정의된 타겟 이름
            duration: 퍼징 지속 시간 (초)
            auto_analyze: 크래시 발생 시 자동 분석 여부
        """
        if target_name not in self.config["targets"]:
            console.print(f"[red]Unknown target: {target_name}[/red]")
            console.print(f"Available: {list(self.config['targets'].keys())}")
            return

        target = self.config["targets"][target_name]
        analysis_cfg = self.config.get("analysis", {})

        # 디렉토리 설정
        work_dir = Path(f"work/{target_name}")
        output_dir = work_dir / "afl_output"
        output_dir.mkdir(parents=True, exist_ok=True)

        fuzz_binary = target["fuzz_binary"].format(build_dir=str(work_dir / "build"))
        seed_dir = target.get("seed_dir", "corpus/default/")

        # 시드 코퍼스 준비
        seed_path = Path(seed_dir)
        if not seed_path.exists() or not list(seed_path.iterdir()):
            seed_path.mkdir(parents=True, exist_ok=True)
            # 기본 시드 생성
            (seed_path / "seed_0").write_bytes(b"AAAA")
            console.print("[yellow]Created default seed corpus[/yellow]")

        console.print(Panel(
            f"[bold]AI-Fuzzer[/bold]\n"
            f"Target: {target_name}\n"
            f"Binary: {fuzz_binary}\n"
            f"Duration: {duration}s\n"
            f"Auto-analyze: {auto_analyze}",
            title="Fuzzing Session",
        ))

        # AFL++ 명령어 구성
        afl_cmd = [
            "afl-fuzz",
            "-i", str(seed_path),
            "-o", str(output_dir),
            "-t", "1000",  # 1초 타임아웃
            "-m", "none",  # 메모리 제한 없음 (ASan과 호환)
        ]

        # 딕셔너리 추가
        if target.get("dictionary"):
            afl_cmd.extend(["-x", target["dictionary"]])

        afl_cmd.extend(["--", fuzz_binary])
        afl_cmd.extend(target.get("fuzz_args", "@@").split())

        console.print(f"\n[dim]$ {' '.join(afl_cmd)}[/dim]\n")

        # 크래시 매니저/분석기 초기화
        crash_mgr = CrashManager(str(output_dir / "default"), fuzz_binary)
        analyzer = VulnAnalyzer(
            model=analysis_cfg.get("model", "claude-opus-4-6"),
            max_tokens=analysis_cfg.get("max_tokens", 8192),
            cost_limit_usd=analysis_cfg.get("cost_limit_usd", 10.0),
        )
        reporter = ReportGenerator(output_dir=self.config.get("reporting", {}).get("output_dir", "reports/"))

        # 시그널 핸들러 (Ctrl+C로 깔끔하게 종료)
        self.running = True
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)

        # AFL++ 시작
        try:
            self.afl_process = subprocess.Popen(
                afl_cmd,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
        except FileNotFoundError:
            console.print("[red]afl-fuzz not found. Install AFL++:[/red]")
            console.print("[dim]  sudo apt install afl++[/dim]")
            return

        console.print("[green]AFL++ started[/green]\n")
        start_time = time.time()
        check_interval = 30  # 30초마다 크래시 체크
        total_analyzed = 0

        try:
            while self.running and (time.time() - start_time) < duration:
                # AFL++ 프로세스 상태 확인
                if self.afl_process.poll() is not None:
                    console.print("[red]AFL++ process exited unexpectedly[/red]")
                    break

                # 주기적으로 크래시 수집
                time.sleep(check_interval)
                elapsed = int(time.time() - start_time)

                new_crashes = crash_mgr.collect_crashes()
                if new_crashes:
                    console.print(
                        f"\n[{elapsed}s] Found [bold red]{len(new_crashes)}[/bold red] "
                        f"new unique crash(es)"
                    )

                    if auto_analyze:
                        for crash in new_crashes:
                            console.print(
                                f"  Analyzing: {crash.crash_type} "
                                f"in {crash.function_name or 'unknown'}..."
                            )
                            result = analyzer.analyze_crash(crash)
                            crash.analysis_result = result
                            total_analyzed += 1

                            if "error" not in result:
                                severity = result.get("exploitability", "unknown")
                                cwe = result.get("cwe_id", "?")
                                console.print(
                                    f"    → [{severity.upper()}] {cwe}: "
                                    f"{result.get('root_cause', '?')[:80]}"
                                )
                                # 리포트 생성
                                reporter.generate_crash_report(crash, result)
                            else:
                                console.print(f"    → [red]{result['error']}[/red]")

                # 상태 출력
                summary = crash_mgr.summary()
                stats = self._read_afl_stats(output_dir / "default" / "fuzzer_stats")
                self._print_status(elapsed, duration, summary, stats, analyzer)

        finally:
            self._stop_afl()

        # 최종 결과
        console.print("\n" + "=" * 60)
        console.print("[bold]Fuzzing Session Complete[/bold]\n")

        summary = crash_mgr.summary()
        table = Table(title="Final Results")
        table.add_column("Metric", style="cyan")
        table.add_column("Value", style="green")
        table.add_row("Duration", f"{int(time.time() - start_time)}s")
        table.add_row("Unique crashes", str(summary["total_unique"]))
        table.add_row("Analyzed", str(total_analyzed))
        table.add_row("API cost", f"${analyzer.total_cost_usd:.4f}")

        for ctype, count in summary.get("by_type", {}).items():
            table.add_row(f"  {ctype}", str(count))
        console.print(table)

        # 상태 저장
        crash_mgr.save_state(str(work_dir / "crash_state.json"))

    def _read_afl_stats(self, stats_file: Path) -> dict:
        """AFL++ fuzzer_stats 파일 파싱"""
        stats = {}
        if stats_file.exists():
            try:
                for line in stats_file.read_text().splitlines():
                    if ":" in line:
                        key, val = line.split(":", 1)
                        stats[key.strip()] = val.strip()
            except Exception:
                pass
        return stats

    def _print_status(self, elapsed, duration, summary, afl_stats, analyzer):
        """실시간 상태 출력"""
        execs = afl_stats.get("execs_done", "?")
        speed = afl_stats.get("execs_per_sec", "?")
        paths = afl_stats.get("corpus_count", "?")
        console.print(
            f"  [{elapsed}/{duration}s] "
            f"execs={execs} speed={speed}/s "
            f"corpus={paths} "
            f"crashes={summary['total_unique']} "
            f"cost=${analyzer.total_cost_usd:.3f}",
            style="dim",
        )

    def _signal_handler(self, sig, frame):
        """Ctrl+C 핸들러"""
        console.print("\n[yellow]Stopping fuzzer...[/yellow]")
        self.running = False

    def _stop_afl(self):
        """AFL++ 프로세스 종료"""
        if self.afl_process and self.afl_process.poll() is None:
            self.afl_process.terminate()
            try:
                self.afl_process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.afl_process.kill()
            console.print("[dim]AFL++ stopped[/dim]")


def main():
    parser = argparse.ArgumentParser(description="AI-Fuzzer: Binary Vulnerability Hunter")
    parser.add_argument("--target", required=True, help="타겟 이름 (targets.yaml 참조)")
    parser.add_argument("--duration", type=int, default=3600, help="퍼징 시간 (초)")
    parser.add_argument("--config", default="configs/targets.yaml", help="설정 파일")
    parser.add_argument("--no-analyze", action="store_true", help="자동 분석 비활성화")
    args = parser.parse_args()

    orchestrator = FuzzOrchestrator(config_path=args.config)
    orchestrator.run(
        target_name=args.target,
        duration=args.duration,
        auto_analyze=not args.no_analyze,
    )


if __name__ == "__main__":
    main()
