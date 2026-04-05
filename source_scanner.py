"""
source_scanner.py - Nicholas Carlini 스타일 소스 코드 취약점 스캐너

소스 트리의 모든 C/C++ 파일을 순회하며
Claude Opus 4.6에게 취약점을 찾도록 지시합니다.

참고: Nicholas Carlini가 Linux 커널에서 23년 된 NFS 힙 오버플로우를
발견한 것과 동일한 접근법입니다.
"""

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path
from typing import Generator

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, BarColumn
from rich.table import Table

from .analyzer import VulnAnalyzer

console = Console()

# 분석 대상 확장자
TARGET_EXTENSIONS = {".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp"}

# 스킵할 디렉토리 패턴
SKIP_DIRS = {
    "test", "tests", "testing", "doc", "docs", "documentation",
    "examples", "samples", "scripts", "tools", "third_party",
    "vendor", ".git", "build", "cmake", "__pycache__",
}


def iter_source_files(
    target_dir: str,
    extensions: set[str] = TARGET_EXTENSIONS,
    skip_dirs: set[str] = SKIP_DIRS,
    max_file_size: int = 100_000,
) -> Generator[Path, None, None]:
    """소스 파일을 순회 (크기 제한, 디렉토리 필터 적용)"""
    root = Path(target_dir)
    if not root.is_dir():
        console.print(f"[red]Error: {target_dir} is not a directory[/red]")
        return

    for path in sorted(root.rglob("*")):
        # 디렉토리 필터
        if any(skip in path.parts for skip in skip_dirs):
            continue

        # 확장자 필터
        if path.suffix.lower() not in extensions:
            continue

        # 크기 필터
        try:
            if path.stat().st_size > max_file_size:
                continue
            if path.stat().st_size < 100:  # 너무 작은 파일 스킵
                continue
        except OSError:
            continue

        yield path


def prioritize_files(files: list[Path]) -> list[Path]:
    """
    취약점이 있을 가능성이 높은 파일을 우선 분석

    우선순위 기준:
    1. 네트워크/파싱 관련 키워드 포함
    2. 파일 크기 (중간 크기가 가장 유망)
    3. 특정 함수 호출 패턴 (memcpy, strcpy 등)
    """
    DANGER_KEYWORDS = {
        "parse", "decode", "read", "recv", "input", "buffer",
        "packet", "header", "request", "handler", "process",
        "deserialize", "unmarshal", "convert", "transform",
    }

    DANGER_FUNCTIONS = {
        "memcpy", "strcpy", "strncpy", "sprintf", "sscanf",
        "gets", "strcat", "strncat", "atoi", "atol",
        "malloc", "realloc", "free", "calloc",
    }

    def score(path: Path) -> float:
        s = 0.0
        name_lower = path.stem.lower()

        # 파일명에 위험 키워드 포함
        for kw in DANGER_KEYWORDS:
            if kw in name_lower:
                s += 10.0
                break

        # 파일 내용 빠른 스캔
        try:
            content = path.read_text(errors="replace").lower()
            for func in DANGER_FUNCTIONS:
                count = content.count(func)
                if count > 0:
                    s += min(count * 2.0, 20.0)  # cap at 20
        except Exception:
            pass

        # 중간 크기 선호 (1KB~30KB)
        try:
            size = path.stat().st_size
            if 1000 < size < 30000:
                s += 5.0
        except Exception:
            pass

        return s

    return sorted(files, key=score, reverse=True)


def run_scan(
    target_dir: str,
    output_file: str = "reports/source_scan_results.json",
    max_files: int = 100,
    cost_limit: float = 10.0,
    prioritize: bool = True,
):
    """소스 스캔 실행"""
    console.print(f"\n[bold]AI-Fuzzer Source Scanner[/bold]")
    console.print(f"Target: {target_dir}")
    console.print(f"Model: claude-opus-4-6")
    console.print(f"Cost limit: ${cost_limit:.2f}\n")

    # 파일 수집
    files = list(iter_source_files(target_dir))
    if not files:
        console.print("[red]No source files found[/red]")
        return

    console.print(f"Found [cyan]{len(files)}[/cyan] source files")

    if prioritize:
        files = prioritize_files(files)
        console.print("[green]Files prioritized by vulnerability likelihood[/green]")

    files = files[:max_files]
    console.print(f"Scanning first [cyan]{len(files)}[/cyan] files\n")

    # 분석기 초기화
    analyzer = VulnAnalyzer(cost_limit_usd=cost_limit)

    results = []
    vulns_found = 0
    files_scanned = 0

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        console=console,
    ) as progress:
        task = progress.add_task("Scanning...", total=len(files))

        for file_path in files:
            # 예산 체크
            if analyzer.budget_remaining <= 0:
                console.print("\n[yellow]Budget exhausted, stopping scan[/yellow]")
                break

            rel_path = file_path.relative_to(target_dir) if target_dir else file_path
            progress.update(task, description=f"Scanning {rel_path}")

            # Claude에게 분석 요청
            result = analyzer.scan_source_file(
                str(file_path),
                hint=f"Look carefully at {file_path.name}",
            )

            files_scanned += 1

            # 결과 처리
            if "vulnerabilities" in result:
                vulns = result["vulnerabilities"]
                if vulns:
                    vulns_found += len(vulns)
                    for v in vulns:
                        v["file"] = str(rel_path)
                        results.append(v)
                        severity = v.get("severity", "unknown")
                        color = {
                            "critical": "red",
                            "high": "yellow",
                            "medium": "cyan",
                            "low": "dim",
                        }.get(severity, "white")
                        console.print(
                            f"  [{color}][{severity.upper()}][/{color}] "
                            f"{v.get('title', 'Unknown')} in {rel_path}"
                        )

            elif "error" in result:
                console.print(f"  [red]Error: {result['error']}[/red]")

            progress.advance(task)

            # Rate limiting: 너무 빠르게 요청하지 않도록
            time.sleep(1)

    # 결과 저장
    output_path = Path(output_file)
    output_path.parent.mkdir(parents=True, exist_ok=True)

    report = {
        "scan_info": {
            "target": target_dir,
            "timestamp": datetime.now().isoformat(),
            "files_scanned": files_scanned,
            "total_files": len(files),
            "vulns_found": vulns_found,
            "cost_usd": analyzer.total_cost_usd,
        },
        "vulnerabilities": results,
    }
    output_path.write_text(json.dumps(report, indent=2, ensure_ascii=False))

    # 결과 테이블 출력
    console.print(f"\n[bold]Scan Complete[/bold]")

    table = Table(title="Results Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("Files scanned", str(files_scanned))
    table.add_row("Vulnerabilities found", str(vulns_found))
    table.add_row("Total cost", f"${analyzer.total_cost_usd:.4f}")
    table.add_row("Budget remaining", f"${analyzer.budget_remaining:.4f}")
    table.add_row("Report saved to", str(output_path))
    console.print(table)

    if results:
        console.print(f"\n[bold]Top Findings:[/bold]")
        vuln_table = Table()
        vuln_table.add_column("Severity", width=10)
        vuln_table.add_column("CWE", width=12)
        vuln_table.add_column("File", width=30)
        vuln_table.add_column("Description", width=40)
        for v in sorted(results, key=lambda x: {
            "critical": 0, "high": 1, "medium": 2, "low": 3
        }.get(x.get("severity", "low"), 4))[:10]:
            vuln_table.add_row(
                v.get("severity", "?"),
                v.get("cwe_id", "?"),
                v.get("file", "?"),
                v.get("title", "?")[:40],
            )
        console.print(vuln_table)


def main():
    parser = argparse.ArgumentParser(
        description="AI-Fuzzer Source Scanner (Nicholas Carlini style)"
    )
    parser.add_argument("--target-dir", required=True, help="소스 코드 디렉토리")
    parser.add_argument("--output", default="reports/source_scan_results.json")
    parser.add_argument("--max-files", type=int, default=100, help="최대 스캔 파일 수")
    parser.add_argument("--cost-limit", type=float, default=10.0, help="비용 제한 (USD)")
    parser.add_argument("--no-prioritize", action="store_true", help="파일 우선순위 비활성화")
    args = parser.parse_args()

    run_scan(
        target_dir=args.target_dir,
        output_file=args.output,
        max_files=args.max_files,
        cost_limit=args.cost_limit,
        prioritize=not args.no_prioritize,
    )


if __name__ == "__main__":
    main()
