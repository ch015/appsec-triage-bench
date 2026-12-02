# appsec-triage-bench

> **상태: v0.3 (0.3.0).**
> - **`atb triage`**: 내 저장소의 SAST·SCA 결과(SARIF)를 도구 간·스캔 간 중복 제거하고, 신규·기존·해결로 나누고, 우선순위와 오탐 가능성을 이유와 함께 매긴다. 보고서(Markdown, HTML), GitHub에 올릴 수 있는 SARIF, JSON, CI 종료 코드를 낸다. 공개 오픈소스 3개(Python, Java, Go)에서 실제 도구로 끝까지 돌려 확인했다([실사용 검증](docs/real-world-validation.md)).
> - **벤치마크**: 트리아지 방법을 공개 데이터(OWASP BenchmarkJava, BenchmarkPython)와 실제 도구 출력으로 비교한다. 사람 판정 레이블은 **0건**, LLM은 **모의 응답만** 있다.
>
> 먼저 [되는 것과 안 되는 것](#되는-것과-안-되는-것)을 본다.

## 내 데이터로 5분 안에 써 보기

필요한 것: [uv](https://docs.astral.sh/uv/) 0.12 이상(0.12.19에서 확인). Python 3.12~3.14가 없으면 uv가 받는다. 스캐너는 이미 쓰는 것을 그대로 쓴다. 출력이 SARIF 2.1.0이면 된다.

```bash
# 1) 설치 (CLI 하나: atb)
uv tool install git+https://github.com/ch015/appsec-triage-bench
#    의존성 버전까지 uv.lock과 같게: clone에서
#    uv tool install --constraints constraints.txt ./appsec-triage-bench
atb --version

# 2) 내 저장소에서 스캐너를 SARIF로 돌린다. 예시이고, 이미 쓰는 도구면 된다.
cd ~/src/my-project
uvx --from 'bandit[sarif]==1.9.4' bandit -r . -f sarif -o bandit.sarif --exit-zero   # Python
#   semgrep scan --config <내 규칙> --sarif -o semgrep.sarif
#   trivy fs --scanners vuln --format sarif -o trivy.sarif .
#   gosec -fmt sarif -out gosec.sarif ./...      spotbugs -sarif=spotbugs.sarif ...
#   codeql database analyze ... --format=sarif-latest --output=codeql.sarif

# 3) 트리아지
atb triage --sarif bandit.sarif --repo . --out-dir atb-out
open atb-out/report.html            # 또는 atb-out/report.md, atb-out/triage.json

# 4) 다음 스캔부터는 지난 결과를 기준선으로: 새로 생긴 high 이상이 있으면 exit 1
atb triage --sarif bandit.sarif --repo . --baseline atb-out/triage.json \
    --fail-on high --out-dir atb-out-2
```

실제 출력 일부. fzf v0.70.0 → v0.75.0을 gosec, Semgrep, Trivy로 돌린 결과다([실사용 검증](docs/real-world-validation.md)).

```
165 results -> 144 issues (21 merged, 21 multi-tool)
by priority: critical 0, high 8, medium 57, low 78, info 1
baseline: new 22, unchanged 121, updated 1, absent 4
gate --fail-on high (new): 4 breaching -> exit 1

| I00004 | high 75.8 | 0.09 | new | Semgrep OSS, gosec | G702 | src/tmux.go:206 | gosec severity HIGH; reported by 2 tools; ... |
```

이 줄은 도구 출력이지 취약점 판정이 아니다. fzf는 사용자가 설정한 명령을 실행하는 것이 기능이고, 사람이 검토하지 않았다([실사용 검증](docs/real-world-validation.md#what-this-does-and-does-not-show)).

- **결과 읽기**: 이슈마다 우선순위(0~100, critical/high/medium/low/info)와 오탐 가능성(0~1)이 있고, 둘 다 어떤 신호로 정해졌는지 적혀 있다. 예: 도구 심각도, 두 도구 일치, 데이터 흐름, 테스트 코드, 억제 주석, KEV, 수정 버전 유무, 내 과거 판정. `triage.json`에 모든 결과와 이유가 있다.
- **오탐 판정 기록**: `--decisions decisions.yaml`에 지문(fingerprint)별로 `false-positive` 또는 `accepted-risk`와 이유를 적으면, 해당 이슈는 게이트에서 빠진다. 같은 규칙에 판정이 3건 이상 쌓이면 그 규칙의 다른 결과의 오탐 가능성에도 반영된다.
- **CI**: GitHub Actions 예시(스캔 → 기준선 → PR 게이트 → code scanning 업로드)와 pre-commit 훅이 있다. [docs/ci.md](docs/ci.md)를 본다.
- **스캐너가 없을 때**: 이 저장소가 고정한 도구를 로컬 컨테이너에서 `--network none`으로 돌릴 수 있다. 컨테이너 엔진이 필요하다.
  - Bandit은 `atb tools fetch --tool bandit` 다음에 `atb scan --tool bandit --tree . --out bandit.sarif`를 쓴다.
  - Semgrep(`atb scan --tool semgrep --tree .`)은 기본으로 이 프로젝트의 Java·Python·Go 규칙을 모두 쓴다. `--config python`처럼 하나만 고를 수 있다. 스캔한 파일이 0개면 경고한다.
  - 도구 설치 파일은 `ATB_DATA_DIR`(기본 `./data`)에 둔다. `atb run`과 `atb t1 run`도 이 값을 따른다.

옵션 전체는 `atb triage --help`, 동작과 점수식은 [docs/triage.md](docs/triage.md)에 있다.

## `atb triage`가 하는 일

| 항목 | 내용 |
|---|---|
| 입력 | SARIF 2.1.0 여러 개(gzip 가능, 파일당 2 GiB 이하), `--repo` 소스 경로, 선택: `--baseline`(이전 `triage.json`), `--decisions`, `--kev`(CISA KEV JSON) |
| 확인한 생산자 | 실제 출력으로 확인: Semgrep CE 1.186.0, Bandit 1.9.4, SpotBugs 4.10.5 + FSB 1.14.0, gosec 2.30.0, Trivy 0.77.0. CodeQL SARIF는 같은 표준 필드로 읽지만 v0.3에서 트리아지로 돌려 보지는 않았다. 그 밖의 SARIF도 표준 필드로 읽는다 |
| 중복 제거 | 같은 결과의 반복. 다른 도구의 결과는 같은 파일, ±3줄 안, 같은 CWE 계열이고 서로 가장 가까울 때 합친다. **CWE가 없는 결과**는 규칙 번호가 대응하는 같은 줄의 결과(Ruff `S###` = Bandit `B###`)와만 합쳐지고, 그 밖에는 따로 남는다(경고가 나온다). SCA는 취약점 ID, 패키지, 매니페스트 기준이다 |
| 스캔 간 추적 | 줄 내용 기반 지문(`atb1:`)이라 위에 줄이 늘어도 유지되고, 다른 디렉터리로 옮긴 파일도 따라간다. 상태는 `new`, `unchanged`, `updated`, `absent`(SARIF `baselineState`). 기준선이 있을 때 게이트는 새 이슈와 함께 **줄이 바뀌어 근접도로만 맞춘 이슈**, **우선순위 등급이 오른 이슈**도 센다 |
| 점수 | 우선순위와 오탐 가능성. 손으로 정한 가중치이고 학습 모델이 아니다. 모든 신호와 기여량을 기록한다 |
| 출력 | `triage.json`(스키마 있음), `report.md`, `report.html`(스크립트와 외부 자원 없음, 단일 파일), `triaged.sarif`(GitHub 업로드 제약 검사를 통과해야 함) |
| 종료 코드 | 0 통과, 1 `--fail-on` 이상인 이슈 있음(기준선이 있으면 위의 "새로 센" 이슈만), 2 입력·사용 오류, 3 내부 오류(버그) |
| 처리량 | 합성 10만 건(SARIF 24.8 MB): 12.3~12.4초(약 8,100건/초), 기준선 비교 포함 21.7~32.6초, 최대 메모리 약 2 GB. 실제 저장소 6회는 각 0.3초 미만이다(Apple 실리콘, Python 3.12, `scripts/triage_throughput.py`) |

**점수가 얼마나 맞는가.** 정답이 있는 OWASP Benchmark로 쟀다.
- 내 판정 없이 쓰면 오탐 가능성은 실제 결과와 오탐을 **구분하지 못한다**. AUC는 BenchmarkJava+SpotBugs 0.500, BenchmarkPython+Bandit 0.525다(정답이 있는 결과 전체). 벤치마크에는 테스트 코드, 벤더 코드, 억제 주석 같은 맥락 신호가 없기 때문이다.
- 케이스 절반의 판정을 넣고 나머지 절반에서 재면 0.72, 0.85로 오른다. 같은 규칙의 과거 판정이 효과를 낸 것이다.
- 실제 프로젝트에서는 맥락 신호가 켜진다. 예: Flask의 Bandit 결과 1,033건 중 `assert` 1,004건이 모두 low다. 다만 정답이 없어 그 정확도는 재지 못했다. 자세한 내용은 [docs/triage.md](docs/triage.md#how-well-do-the-scores-work)에 있다.

## 실사용 검증

공개 오픈소스 3개를 커밋 두 개씩 고정해 실제 도구로 스캔하고, 앞 커밋 결과를 기준선으로 뒤 커밋을 트리아지했다. `scripts/real_world_validation.sh` 한 번으로 재현된다. 자세한 내용은 [docs/real-world-validation.md](docs/real-world-validation.md)에 있다.

| 프로젝트 (언어) | 커밋 | 도구 | 결과 → 이슈 (병합) | 기준선 대비 new / unchanged / updated / absent | `--fail-on high` |
|---|---|---|---|---|---|
| Flask (Python) | 3.1.0 → 3.1.3 | Bandit, Semgrep(자체 규칙), Trivy | 1,053 → 1,049 (4) | 13 / 1,024 / 12 / 6 | exit 1 |
| commons-text (Java) | 1.14.0 → 1.15.0 | SpotBugs+FSB(빌드 후), Semgrep, Trivy | 12 → 12 (0) | 2 / 9 / 1 / 1 | exit 0 |
| fzf (Go) | v0.70.0 → v0.75.0 | gosec, Semgrep(자체 규칙), Trivy | 165 → 144 (21) | 22 / 121 / 1 / 4 | exit 1 |

- 개발 기기에서 2026-12-02~03에 실행했다(Trivy DB 2026-12-02). 새 clone 검증에서 다시 실행한 결과는 아래 "검증 기록"에 있다.
- 6회 모두 `triaged.sarif`가 OASIS SARIF 2.1.0 스키마 오류 0건이고 GitHub 업로드 제약 검사를 통과했다.
- **확인하지 않은 것**:
  - 우선순위와 오탐 가능성이 이 프로젝트들에서 맞는지. 사람이 결과를 검토하지 않았다.
  - GitHub code scanning에 실제로 올렸을 때 어떻게 보이는지.
  - 실제 GitHub Actions에서의 실행. 예시 워크플로는 문법과 산출물만 확인했고, pre-commit 훅은 로컬에서 실제로 실행했다.

## 되는 것과 안 되는 것

"실제 실행"은 실제 공개 데이터나 공개 오픈소스에 실제 도구를 로컬 환경에서 끝까지 돌려 결과를 확인했다는 뜻이다. 합성 데이터로만 확인한 것은 "테스트만"으로 적는다.

| 구분 | 되는 것 | 상태 | 안 되는 것 (이유) |
|---|---|---|---|
| 트리아지 | `atb triage`: 중복 제거, 기준선 상태, 점수와 이유, 판정 파일, KEV, MD/HTML/JSON/SARIF, 종료 코드 | 실제 실행 (OSS 3개) | SARIF 외 형식(Semgrep JSON, SpotBugs XML 등). 파일 **이름** 변경 추적(디렉터리 이동은 됨). CWE도 규칙 대응표도 없는 도구 간 병합. 여러 저장소를 한 번에 처리. 점수의 정확도는 판정 없이는 보장되지 않음(위) |
| CI | pre-commit 훅, GitHub Actions 예시, 이 저장소 CI의 트리아지 검사 | pre-commit 로컬 실제 실행 | 예시 워크플로의 GitHub 실행, code scanning 표시 (확인 안 함) |
| 스캔 | `atb scan --tool semgrep\|bandit\|spotbugs\|gosec\|trivy --tree DIR`: digest 고정 이미지, `--network none` | 실제 실행 | `atb scan --tool codeql`은 벤치마크 데이터셋 전용 (내 코드는 CodeQL CLI를 직접 쓰고 SARIF를 넘긴다) |
| 벤치마크 데이터 | OWASP BenchmarkJava 1.2, BenchmarkPython 0.1 (`atb fetch`, SHA-256 고정) | 실제 실행 | Juliet, CVEfixes, GHSA/KEV/EPSS 기반 SCA 정답 (다음 버전) |
| 벤치마크 스캔 | Semgrep CE, CodeQL(로컬 층), SpotBugs+FSB(Java, javac 컴파일 후), Bandit(Python) | 실제 실행 | CodeQL 결과 공개 (약관 해석 ⚖️) |
| T3 오탐 판정 | 기준선 4개, 누수 바닥값, dev/test 단계, 도구별 CWE 대응표 | 실제 실행 (dev 단계) | test 단계 (사전 등록 전이라 잠금) |
| T2 우선순위 | `rk-*` 기준선, nDCG·AP·Effort@Recall80 | 실제 실행 | KEV·EPSS 기반 SCA 우선순위 정답 (v0.5) |
| T1 중복 제거 | 섭동 7종, 구성적 세트, B³, Tracking Accuracy, Fingerprint Stability | 실제 실행 (Java) | 가까운 라인·다른 CWE 구성적 세트(v0.2 m-08, 아직 미구현), Python T1 |
| LLM | `fp-llm-0shot`, 공급자 인터페이스, 모의 공급자, opt-in 실제 공급자(누적 예산 상한) | 모의만 | **실제 모델 결과 없음.** 실제 API는 호출하지 않았다 |
| 사람 판정 | `atb annotate sample/agreement`, [절차](docs/annotation-guide.md) | 도구만 | **사람 레이블 0건** |
| 실제 계정·클러스터 | 해당 기능 없음 | — | 이 도구는 SARIF 파일과 로컬 소스만 읽는다. 원격 시스템에 요청하지 않는다 |

## 벤치마크 (연구용)

SAST와 SCA 결과의 **중복 제거, 우선순위, 오탐 판정** 방법을 공개 OSS와 공개 데이터셋으로 비교하는 재현 가능한 벤치마크다. 결정론적으로 채점하고, 버전과 시드를 고정하고, 공개 데이터만 쓴다. 오탐 감소(FPRR)와 **진짜 취약점 손실(TPLR)**은 항상 함께 보고하고, 가설은 test 세트를 열기 전에 사전 등록한다. 설계는 [DESIGN.md](DESIGN.md)에 있다.

### 빠른 시작 (clone 필요)

```bash
git clone https://github.com/ch015/appsec-triage-bench.git
cd appsec-triage-bench
uv sync --locked                                   # uv.lock 그대로 설치
uv run pytest                                      # 오프라인 테스트 전체
uv run atb run experiments/sample-fp-rule.yaml     # 합성 샘플: T3 + T2 (dev 단계)
uv run atb t1 run experiments/sample-t1.yaml       # 합성 샘플: T1 (커밋된 실제 Semgrep 출력)
uv run atb run experiments/sample-llm-mock.yaml    # 합성 샘플: LLM 경로 (모의 응답)
```

위 명령은 네트워크 없이 동작한다(`uv sync`의 패키지 내려받기 제외). 컨테이너 엔진과 비밀값도 필요 없다.
- 첫 실행 때 `data/secrets/sanitize-salt`(정제 ID용 무작위 값, git 제외)가 만들어진다.
- `atb run`의 기본은 **dev 단계**(dev 안 그룹 5-겹 교차 검증)이고, test는 채점하지 않는다.
- `--phase test`는 실험 파일에 사전 등록 파일과 SHA-256이 고정되어 있을 때만 동작한다.

샘플 출력 일부. **합성 코드와 가상의 도구(`fixture-sast`)에 대한 수치라 실제 성능과 무관하다.**

```
| method | FPRR | TPLR | J | J 95% CI | MCC | Precision@keep | Brier | ECE |
| fp-tool-level | 0.614 | 0.204 | 0.410 | [0.324, 0.544] | 0.418 | 0.696 | N/A | N/A |
| fp-feat-lr | 1.000 | 0.102 | 0.898 | [0.853, 0.955] | 0.898 | 1.000 | 0.068 | 0.104 |
```

### 벤치마크: 실제 도구 실행

컨테이너 엔진이 필요하다. `docker` CLI와 그 현재 context를 쓰고, 다른 CLI는 `ATB_DOCKER`로 지정한다.
- 개발 기기에서는 Rancher Desktop의 moby(arm64)로 실행했다.
- 이미지는 digest로 고정해 공개 레지스트리에서 받고, 다시 배포하지 않는다.
- 스캔 컨테이너는 `--network none`으로 돈다. 네트워크를 쓰는 단계는 `atb fetch`, `atb tools fetch`, `atb deps resolve`뿐이다.

```bash
uv run atb fetch specs/datasets/owasp-benchmark-java.yaml
uv run atb fetch specs/datasets/owasp-benchmark-python.yaml
# BenchmarkJava: Semgrep CE (공개 층), SpotBugs+FSB (공개 층), CodeQL (로컬 층)
uv run atb scan --tool semgrep --dataset specs/datasets/owasp-benchmark-java.yaml \
    --out scans/semgrep/benchmark-java.sarif
uv run atb run experiments/v0.2-semgrep-fp.yaml
uv run atb deps resolve --dataset specs/datasets/owasp-benchmark-java.yaml   # Maven 잠금 대조
uv run atb tools fetch --tool spotbugs
uv run atb scan --tool spotbugs --dataset specs/datasets/owasp-benchmark-java.yaml \
    --out scans/spotbugs/benchmark-java.sarif                               # javac 컴파일 + 분석
uv run atb run experiments/v0.3-spotbugs-java-fp.yaml
uv run atb tools fetch                                                      # CodeQL 번들
uv run atb scan --tool codeql --dataset specs/datasets/owasp-benchmark-java.yaml \
    --out scans/codeql/benchmark-java.sarif
uv run atb run experiments/v0.2-codeql-fp.yaml
# BenchmarkPython: Bandit (공개 층)
uv run atb tools fetch --tool bandit
uv run atb scan --tool bandit --dataset specs/datasets/owasp-benchmark-python.yaml \
    --out scans/bandit/benchmark-python.sarif
uv run atb run experiments/v0.3-bandit-python-fp.yaml
# T1 (Java)
uv run atb t1 prepare --dataset specs/datasets/owasp-benchmark-java.yaml --out-dir scans/t1
T=data/cache/t1/owasp-benchmark-java/seed-20261130
for k in base revision composite; do
  uv run atb scan --tool semgrep --dataset specs/datasets/owasp-benchmark-java.yaml \
      --tree $T/$k --out scans/t1/$k.semgrep.sarif
done
uv run atb t1 run experiments/v0.2-t1-semgrep.yaml
```

소요 시간(새 clone 검증 실측)은 아래 "검증 기록"에 있다. 스캔 1회(그 스캔의 컨테이너 전부)는 기본 30분에서 멈추고 컨테이너를 이름으로 종료한다. 큰 코드베이스는 `ATB_SCAN_TIMEOUT_S`(초)로 늘린다.

**T3 결과 (dev 단계, 그룹 5-겹 CV). J는 Youden's J, 바닥값은 도구 정보를 뺀 대조군의 J다.**

| 데이터 + 도구 | 평가 결과 / 클러스터 | fp-rule-prior J (바닥값) | fp-feat-lr J (바닥값) | 최근접 이웃 J | AP: rk-random / rk-level / fp-feat-lr |
|---|---|---|---|---|---|
| BenchmarkJava + Semgrep CE (자체 규칙) | 830 / 131 | 0.333 (0.290) | 0.458 (0.456) | 0.293 | 약 0.74~0.75 / 0.717~0.720 / 0.934 |
| BenchmarkJava + SpotBugs 4.10.5 + FSB 1.14.0 | 1,247 / 143 | 0.299 (0.329) | 0.568 (0.566) | 0.293 | 0.671 / 0.671 / 0.936 |
| BenchmarkPython + Bandit 1.9.4 | 201 / 45 | 0.501 (0.396) | 0.534 (0.534) | −0.004 | 0.597~0.600 / 0.701 / 0.890 |

- 세 경우 모두 `fp-feat-lr`의 J는 도구 정보 0인 대조군과 거의 같다. 해석은 **"이 기준선은 범주(CWE) 정보와 코드 유사도 위에 도구 고유 정보를 거의 더하지 못한다"**이다.
- 대조군도 결과의 CWE는 남기므로 바닥값에는 범주별 TP 비율이라는 정당한 신호가 들어 있다.
- SpotBugs는 결과 11,327건 중 8,798건이 다른 CWE를 보고하는 부수 결과(incidental)라 채점에서 빠진다. 예: 입력 사용 자체를 알리는 SERVLET_PARAMETER.
- Bandit의 CWE는 벤치마크 범주와 다른 경우가 있다. 예: eval을 CWE-78로 보고한다. 그래서 CWE 대응표(`specs/cwe/benchmark-python.yaml`)에 규칙별 매핑을 명시했다. 바꾸면 정답 레이블이 바뀐다.
- BenchmarkPython의 dev 결과는 201건이라 신뢰구간이 넓다(fp-rule-prior J [0.251, 0.694]).
- test 단계는 사전 등록 전이라 열지 않았다.

**T1 (Semgrep만, 공개 층, `v0.2-t1-semgrep.yaml`)**:
- 기본 결과 2,245건 중 정답 대응은 1,673쌍이다.
- Tracking Accuracy(짝 일치)는 dd-none 0.146, dd-exact 0.705, dd-loc-cwe 0.849, dd-fp(자체 지문) 0.966이다.
- Fingerprint Stability는 지문이 유지되어야 하는 섭동 5종에서 1.000, 지역 변수 이름 변경에서 0.770이다.
- 구성적 세트(파일당 케이스 2개)는 Semgrep만으로는 판별력이 거의 없다. B³ F1은 0.993~1.000이고, 위생 검사와 모든 지표가 같다.
- 가까운 라인과 다른 CWE 쌍으로 구성적 세트를 다시 만드는 일은 아직 하지 않았다(v0.2 리뷰 m-08).

**CodeQL**: 약관상 공유·배포가 금지된 도구이고, 정제한 로컬 사본에 돌리는 것이 허용되는지는 법적 해석이 남아 있다(⚖️, DESIGN §4.3).
- 그래서 CodeQL SARIF를 입력으로 쓴 실행은 **실행 전체가 로컬 층**이 된다.
- 보고서 첫머리에 LOCAL TIER 경고가 붙고, `publishable.json`은 `manifest.json`만 공개 가능으로 둔다.
- 이 README에는 CodeQL을 입력으로 쓴 점수를 싣지 않는다(DESIGN §4.5-5).

### LLM 트리아지 (모의만)

- `fp-llm-0shot`은 결과와 정제된 코드 창(±12줄)으로 JSON 판정을 요청한다.
- 실험 파일의 `provider`가 `mock`이면 `examples/sample/llm/mock-responses.jsonl`에서 응답을 찾는다. 이 파일은 `scripts/make_llm_fixture.py`의 **고정 규칙이 만든 것이고 모델 출력이 아니다.**
- 실제 호출(`provider: anthropic`)은 opt-in이다.
  - 환경 변수 다섯 개를 셸에서 export해야 시작한다: `ATB_ALLOW_PAID_API=1`, `ANTHROPIC_API_KEY`, `ATB_LLM_MAX_CALLS`, `ATB_LLM_MAX_TOKENS`, `ATB_LLM_COST_CAP_USD`.
  - `.env` 파일은 읽지 않는다.
  - 실험 파일에 `model`과 `prices`가 있어야 한다.
  - 상한은 `<data_dir>/cache/llm/ledger.jsonl`에 기록되는 누적값이다.
- **실제 유료 API는 호출하지 않았다. 실제 모델 결과는 없다.** 실제 호출 경로는 가짜 HTTP 전송으로만 테스트했다.

## 명령

| 명령 | 하는 일 | 네트워크 | 컨테이너 |
|---|---|---|---|
| `atb triage --sarif F... [--repo D] [--baseline J] [--decisions Y] [--kev K] [--fail-on B]` | 내 SARIF 트리아지 → JSON, MD, HTML, SARIF, 종료 코드 | 없음 | — |
| `atb tools fetch --tool codeql\|bandit\|trivy\|gosec\|spotbugs` | 고정 도구 설치·검증, Trivy DB 받기 | 사용 | bandit, trivy, gosec |
| `atb deps resolve --dataset D \| --go DIR \| --maven-build DIR` | Maven 의존성(잠금 대조), Go 모듈, Maven 빌드(SpotBugs용) | 사용 | 사용 |
| `atb scan --tool T (--tree DIR \| --dataset D) --out F` | 로컬 컨테이너에서 스캔 → SARIF + `.scan.json` | 없음 | 사용 |
| `atb fetch SPEC` / `atb verify SPEC` | 고정 데이터 내려받기·검증 / 재검증 | 사용 / 없음 | — |
| `atb normalize`, `sanitize`, `split`, `export-public` | SARIF 정규화, 정제, 분할, 공개 프로파일 | 없음 | — |
| `atb run EXPERIMENT [--phase dev\|test]` | T3 + T2 (+ LLM 방법) 채점과 보고서 | 없음 | — |
| `atb t1 prepare` / `atb t1 run` | T1 트리·기록 생성 / 채점 | 없음 | — |
| `atb annotate sample RUN --out F` / `atb annotate agreement A B` | 주석 양식 / Cohen's κ | 없음 | — |
| `atb methods` | 방법 목록 | 없음 | — |

모든 명령에 `--help`가 있다. 벤치마크 명령(`run`, `t1`, `fetch` 등)은 clone 안에서 실행한다. `triage`, `tools fetch`, `scan --tree`, `deps resolve --go/--maven-build`는 설치된 CLI만으로 동작한다.

## 테스트와 CI

- `uv run pytest`는 오프라인 테스트만 돌린다(TCP/UDP·DNS 차단 가드).
  - 스캔 어댑터는 가짜 `docker` 실행 파일로 테스트한다.
  - 실제 LLM 공급자는 가짜 전송으로 테스트한다.
- `uv run pytest -m network`는 네트워크 테스트만 따로 돈다.
- 자체 Semgrep 규칙은 `rules/semgrep/tests/`의 표시된 예제로 `semgrep --test`가 검사한다(컨테이너 필요, 오프라인).
- `.github/workflows/ci.yml`은 Python 3.12/3.13/3.14에서 다음을 검사한다.
  - 린트, 테스트, 샘플 재현.
  - 커밋된 실제 Semgrep 출력으로 `atb triage` 재실행 바이트 동일성과 종료 코드 0/1/2.
  - 비밀값을 쓰지 않고, 도구·컨테이너를 실행하지 않는다.

## 검증 기록 (v0.3 새 clone)

2026-12-03 00:40~01:29, 커밋 `31bb1d2`(문서·워크플로 수정 전 마지막 코드 커밋)를 로컬 저장소에서 새로 clone해 README 명령 그대로 실행했다. GitHub 원격에서는 받지 않았다(push 전). docker 단계는 공용 잠금으로 한 번에 하나씩 돌렸고, 다른 작업의 잠금을 기다린 시간이 포함되어 있다.

| 단계 | 결과 |
|---|---|
| `uv tool install <clone>` → `atb --version` | `atb 0.3.0`, 의존성 7개 설치. 모든 하위 명령 `--help` 정상 |
| `uv sync --locked`, `ruff check`, `uv run pytest` | 린트 통과, **148 passed, 1 deselected**(네트워크 테스트) 98.7초 |
| 합성 샘플 3개 | 모두 exit 0 |
| "내 데이터로 써 보기"(이 저장소 코드에 Bandit 1.9.4 → `atb triage` → 기준선 재실행) | 427건 → 427 이슈. 재실행 시 unchanged 427, `--fail-on high` exit 0 |
| `scripts/real_world_validation.sh` | 6개 트리아지 모두 위 "실사용 검증" 표와 같은 수(결과, 이슈, 병합, 기준선 상태, 종료 코드). 스캔은 각각 0~12초, Maven 빌드 33·41초, 잠금 대기 포함 1,923초 |
| 벤치마크 Semgrep(Java), SpotBugs(Java), Bandit(Python), T1 | 위 표와 같은 J·바닥값·AP, T1 0.146/0.705/0.966/0.849. 동점이 있는 `rk-random`·`rk-level`만 설치별 솔트에 따라 소수 셋째 자리가 다르다(예: Semgrep rk-level 0.720, Bandit rk-random 0.600). 스캔: Semgrep 97초, SpotBugs 105초, Bandit 15초 |
| 점수 AUC(`scripts/eval_triage_scores.py`, test 절반) | 판정 없이 0.500 / 0.523, dev 판정 이력 포함 0.717 / 0.852. docs/triage.md 표와 같다(그 표의 첫 두 줄 0.500 / 0.525는 정답이 있는 결과 전체 기준) |
| 처리량 10만 건 | 12.4초(8,059건/초), 기준선 비교 32.6초(앞서 21.7초. 같은 기기에서도 흔들린다), 최대 메모리 1.9 GB |
| `gitleaks git` | 53 커밋, **no leaks found** |
| clone `git status` / 남은 `atb-*` 컨테이너 | 깨끗함 / 없음 |

CodeQL 스캔은 이번 검증에서 다시 돌리지 않았다(v0.2에서 바뀌지 않았고 로컬 층 전용).

**v0.3 리뷰 수정 후 재검증 (2026-12-03 02:52~02:58, 커밋 `c8a56d0`)**: 새 clone에서 다음 명령들이 모두 통과했다.
- `uv tool install --constraints constraints.txt`, 전체 테스트 **169 passed**, 합성 샘플, CI의 트리아지 단계(재실행 바이트 동일, exit 0/1/2, `constraints.txt` = `uv.lock`), "내 데이터로 써 보기"
- `scripts/real_world_validation.sh`: 위 "실사용 검증" 표와 같은 수
- `gitleaks git`: 65 커밋, no leaks

검토자가 쓴 실제 사례도 다시 돌렸다.
- requests 2.31.0 → 2.32.3(`requests/` → `src/requests/` 이동): absent 9 → 0, 옮겨진 `auth.py`의 MD5 B324 3건은 `updated`("moved from requests/auth.py"), `--fail-on high` exit 1 → 0.
- 같은 트리에 Ruff 0.17.6 `S` 규칙을 더함: 1,353건 → 681 이슈(672 병합), high 3 / medium 8 / low 670. 수정 전에는 병합 0이었고, 테스트 코드의 `assert`가 medium이었다.
- `atb scan --tool semgrep --tree`(기본 규칙): 21 파일, 10건. 수정 전에는 0 파일이었다.

## 데이터, 도구, 라이선스

저장소에 커밋된 데이터는 직접 만든 합성 샘플(`examples/sample/`, MIT)뿐이다. 그 안의 `t1/*.semgrep.sarif`는 실제 Semgrep CE가 그 합성 코드에서 낸 출력이다. 외부 데이터, 도구, 이미지, 의존성은 포함하지 않고 배포하지 않는다.
- **Semgrep CE 엔진**: LGPL-2.1. 공식 이미지로 수정 없이 실행한다. 규칙은 이 프로젝트의 것(Java, Python, Go, MIT)이고, Semgrep Registry 규칙은 쓰지 않는다.
- **Bandit** Apache-2.0, **gosec** Apache-2.0, **Trivy** Apache-2.0(DB는 Aqua의 trivy-db), **SpotBugs** LGPL-2.1, **Find Security Bugs** LGPL-3.0. 모두 각자 받아 실행하고 다시 배포하지 않는다.
- **CodeQL CLI**: GitHub CodeQL Terms and Conditions. 공유·배포를 금지한다. 각자 `atb tools fetch`로 받는다.
- **OWASP BenchmarkJava** GPL-2.0, **BenchmarkPython** GPL-3.0. 실사용 검증 대상(Flask BSD-3-Clause, commons-text Apache-2.0, fzf MIT)도 내려받기만 하고 커밋하지 않는다.

자세한 출처와 조건은 [NOTICE](NOTICE)와 [DESIGN.md §4](DESIGN.md#4-데이터셋-대상과-라이선스)에 있다.

## 비용

v0.3은 유료 API를 쓰지 않는다(비용 0). 실제 모델을 쓸 때의 추정치는 [DESIGN.md §7.3](DESIGN.md#73-실험-매트릭스와-비용-추정)에 있다.

## 로드맵 요약

| 버전 | 내용 |
|---|---|
| v0.1 | 정제·분할, T3 규칙·통계 기준선, 결정론적 채점기 |
| v0.2 | 실도구 스캔(Semgrep CE, CodeQL), T1·T2 기준선, LLM 인터페이스(모의), 주석 도구 |
| v0.3 | **`atb triage`(실사용 트리아지)**, Bandit·SpotBugs·gosec·Trivy, BenchmarkPython, 실사용 검증 (**현재**) |
| v0.4 | 실제 LLM 실행(opt-in), 가까운 라인 구성적 세트, 실제 OSS(CVEfixes) 약한 정답, 주석자 간 일치도 |
| v0.5 | 우선순위(전향적 KEV), 강건성과 오염 |
| v0.6~1.0 | 에이전트형 트리아지, 지표 동결, 기준 결과 공개 |

## 윤리와 안전

- 공개 OSS와 합성 테스트 코드만 정적으로 분석한다. 운영 중인 시스템, 원격 클러스터, 클라우드 계정에 요청을 보내지 않는다.
- `atb triage`는 사용자가 준 파일만 읽고 아무 데도 보내지 않는다. 보고서에 SARIF 메시지가 그대로 들어가므로, 공유하기 전에 비밀값 스캐너 결과 등이 섞이지 않았는지 확인한다.
- 익스플로잇이나 PoC를 만들지 않는다. 알려지지 않은 취약점을 우연히 발견하면 해당 프로젝트에 비공개로 보고한다([SECURITY.md](SECURITY.md)).
- 사용 제한이 있는 도구는 로컬 층으로 분리하고, 사용자가 각자 약관에 동의하게 한다.

## 기여

의견은 이슈로 환영한다. 기여자는 공개 자료만 사용한다는 클린룸 원칙([DESIGN.md §3.3](DESIGN.md#33-클린룸-원칙))에 동의해야 한다. 사람 주석 참여 방법은 [docs/annotation-guide.md](docs/annotation-guide.md)에, 변경 내역은 [CHANGELOG.md](CHANGELOG.md)에 있다.

## 라이선스

이 저장소의 코드와 문서는 [MIT License](LICENSE)를 따른다. 외부 데이터셋, 규칙, 도구는 각자의 라이선스와 약관을 따르며 이 저장소에 포함되지 않는다([NOTICE](NOTICE)).
