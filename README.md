# AI-Fuzzer: Binary Vulnerability Hunter

> AFL++ 퍼징 + Claude Opus 4.6 자동 분석 파이프라인

## 개요

오픈소스 C/C++ 바이너리를 AFL++로 퍼징하고, 발견된 크래시를 Claude Opus 4.6 API가
자동으로 분석하여 취약점 근본 원인, 심각도(CWE/CVSS), PoC를 생성하는 도구입니다.

## 아키텍처

```
┌─────────────────────────────────────────────┐
│  Phase 1: Fuzzing Engine                    │
│  AFL++ (coverage-guided) + ASan/UBSan build │
│  → crash inputs collected & deduplicated    │
└──────────────────┬──────────────────────────┘
                   │ crash_inputs/
                   ▼
┌─────────────────────────────────────────────┐
│  Phase 2: AI Analysis (Claude Opus 4.6)     │
│  - Static code review (source + decompiled) │
│  - Crash root cause (ASan log parsing)      │
│  - Exploit assessment (severity scoring)    │
│  - PoC generation & validation              │
└──────────────────┬──────────────────────────┘
                   │ reports/
                   ▼
┌─────────────────────────────────────────────┐
│  Phase 3: Report & Dashboard                │
│  - JSON/Markdown vulnerability reports      │
│  - Web dashboard (React + FastAPI)          │
│  - Statistics & coverage tracking           │
└─────────────────────────────────────────────┘
```

## 디렉토리 구조

```
ai-fuzzer/
├── core/
│   ├── fuzzer.py          # AFL++ 퍼징 오케스트레이터
│   ├── analyzer.py        # Claude Opus 4.6 크래시 분석기
│   ├── reporter.py        # 리포트 생성 (JSON/Markdown)
│   ├── crash_manager.py   # 크래시 수집/중복제거/분류
│   └── source_scanner.py  # Nicholas-style 소스 파일 순회 스캐너
├── dashboard/             # React 웹 대시보드 (Phase 3)
├── configs/
│   └── targets.yaml       # 퍼징 타겟 설정
├── scripts/
│   ├── setup_target.sh    # 타겟 빌드 스크립트 (ASan)
│   └── run_pipeline.sh    # 전체 파이프라인 실행
├── reports/               # 생성된 취약점 리포트
├── corpus/                # 퍼징 시드 코퍼스
├── requirements.txt
└── README.md
```

## 빠른 시작

### 1. 설치

```bash
# Python 의존성
pip install -r requirements.txt

# AFL++ 설치 (Ubuntu)
sudo apt install afl++ -y

# 환경변수 설정
export ANTHROPIC_API_KEY="sk-ant-..."
```

### 2. 타겟 빌드 (ASan 적용)

```bash
# 예시: libtiff
./scripts/setup_target.sh libtiff
```

### 3. 파이프라인 실행

```bash
# 퍼징 시작 + 크래시 자동 분석
python -m core.fuzzer --target libtiff --duration 3600

# 또는 소스 스캔 모드 (Nicholas-style)
python -m core.source_scanner --target-dir /path/to/source
```

## 분석 모드

### Mode 1: Fuzz → Analyze (기본)
AFL++로 퍼징 → 크래시 발생 시 자동으로 Claude에게 분석 요청

### Mode 2: Source Scan (Nicholas-style)
소스 파일을 순회하며 Claude에게 취약점 탐색 요청
(Nicholas Carlini의 Linux 커널 스캔 방식)

### Mode 3: Hybrid
퍼징으로 크래시를 발견하면, 해당 함수의 소스코드를
Claude에게 넘겨 추가 취약점 탐색

## 기술 스택

- **퍼징**: AFL++ (coverage-guided fuzzing)
- **새니타이저**: AddressSanitizer, UndefinedBehaviorSanitizer
- **AI 분석**: Claude Opus 4.6 API (`claude-opus-4-6`)
- **파이프라인**: Python 3.11+
- **대시보드**: React + FastAPI (예정)

## 라이선스

MIT
