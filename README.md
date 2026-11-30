# appsec-triage-bench

> **상태: v0.2 (0.2.0).**
> - 실제 분석 도구로 공개 OWASP Benchmark(Java)를 스캔해 그 SARIF로 오탐 판정(T3)·우선순위(T2)·중복 제거(T1) 기준선을 끝까지 돌렸다. 도구는 Semgrep CE와 자체 규칙(공개 층), 그리고 CodeQL CLI(로컬 층)다.
> - LLM 트리아지는 공급자 인터페이스와 **오프라인 모의 응답**으로만 동작한다. **실제 모델 결과는 없다.**
> - 사람 판정은 도구와 절차만 있고 **레이블은 0건**이다.
>
> 아래 ["v0.2에서 되는 것과 안 되는 것"](#v02에서-되는-것과-안-되는-것)을 먼저 본다. 설계는 [DESIGN.md](DESIGN.md)에 있다.

SAST와 SCA 결과의 **중복 제거, 우선순위, 오탐 판정** 방법을 공개 OSS와 공개 데이터셋으로 비교하는 재현 가능한 벤치마크.

- 입력: SARIF 2.1.0 (SAST). SCA 입력(OSV ID 체계)은 계획
- 원칙: 결정론적 채점, 버전과 시드 고정, 공개 데이터만, 오탐 감소(FPRR)와 **진짜 취약점 손실(TPLR)**을 항상 함께 보고, 가설은 test 세트를 열기 전에 사전 등록

## 빠른 시작

필요한 것: [uv](https://docs.astral.sh/uv/) 0.12 이상(0.12.19에서 확인), git. Python은 **3.12, 3.13, 3.14**를 지원한다. 해당 Python이 없으면 uv가 내려받는다.

```bash
git clone https://github.com/ch015/appsec-triage-bench.git
cd appsec-triage-bench
uv sync --locked                                   # uv.lock 그대로 설치
uv run pytest                                      # 오프라인 테스트 전체
uv run atb run experiments/sample-fp-rule.yaml     # 합성 샘플: T3 + T2 (dev 단계)
uv run atb t1 run experiments/sample-t1.yaml       # 합성 샘플: T1 (커밋된 실제 Semgrep 출력)
uv run atb run experiments/sample-llm-mock.yaml    # 합성 샘플: LLM 경로 (모의 응답)
```

모든 명령은 네트워크 없이 동작한다(`uv sync`가 패키지를 내려받는 것은 제외). 컨테이너 엔진과 비밀값도 필요 없다.
- 첫 실행 때 `data/secrets/sanitize-salt`(정제 ID용 무작위 값, git 제외)가 만들어진다.
- `atb run`의 기본은 **dev 단계**(dev 안 그룹 5-겹 교차 검증)이고 test는 채점하지 않는다. `--phase test`는 실험 파일에 사전 등록 파일과 SHA-256이 고정되어 있을 때만 동작한다. 샘플에는 시연용 사전 등록 파일이 있다.

샘플 출력 일부. **합성 코드와 가상의 도구(`fixture-sast`)에 대한 수치라 실제 성능과 무관하다.**

```
| method | FPRR | TPLR | J | J 95% CI | MCC | Precision@keep | Brier | ECE |
| fp-tool-level | 0.614 | 0.204 | 0.410 | [0.324, 0.544] | 0.418 | 0.696 | N/A | N/A |
| fp-feat-lr | 1.000 | 0.102 | 0.898 | [0.853, 0.955] | 0.898 | 1.000 | 0.068 | 0.104 |

T1 temporal tracking (sample, pair accuracy): dd-none 0.178, dd-exact 0.692, dd-fp 0.897, dd-loc-cwe 0.813

| fp-llm-0shot | 0.966 | 0.000 | 0.966 | ...   ← 모의 응답(고정 규칙)이라 거의 완벽하다. 모델 성능 아님
```

## v0.2에서 되는 것과 안 되는 것

"실제 실행"은 실제 데이터(OWASP BenchmarkJava 1.2)와 실제 도구로 끝까지 돌려 결과를 얻었다는 뜻이다.

| 구분 | 되는 것 | 상태 | 안 되는 것 (이유) |
|---|---|---|---|
| 데이터 | `atb fetch`: 고정 URL + 파일·트리 SHA-256 검증 | 실제 실행 | BenchmarkPython, Juliet, CVEfixes, GHSA/KEV/EPSS (다음 버전) |
| 스캔 | `atb scan --tool semgrep`: Semgrep CE 1.186.0 + 자체 규칙 13개, 이미지 digest 고정, `--network none` | 실제 실행 | SpotBugs+FSB, Bandit (바이트코드 빌드 필요, 이번 범위 밖) |
| 스캔 | `atb scan --tool codeql`: CodeQL 2.27.6 buildless, Maven 의존성 잠금 사본으로 타입 해석 | 실제 실행 (로컬 층) | CodeQL 결과 공개, CI 실행 (약관 해석 ⚖️, 아래) |
| T3 오탐 판정 | 규칙·통계 기준선 4개, §6.1 지표, 누수 바닥값, dev/test 단계 | 실제 실행 (dev 단계) | test 단계 (사전 등록 전이라 의도적으로 잠김) |
| T2 우선순위 | `rk-random`, `rk-level`, `rk-fp-score[...]`, nDCG@k·AP·Recall@k%·Effort@Recall80 | 실제 실행 | KEV·EPSS 기반 SCA 우선순위 (v0.5) |
| T1 중복 제거 | `dd-none/exact/fp/loc-cwe`. 시점 간 섭동 7종, 구성적 세트, 도구 간 위생 검사. B³, Tracking Accuracy, Fingerprint Stability | 실제 실행 | 같은 CWE를 가까운 라인에 둔 구성적 세트, `dd-sarif-sdk`, 임베딩·LLM 방법 |
| LLM | `fp-llm-0shot`, 공급자 인터페이스, 모의 공급자, opt-in 실제 공급자(호출·토큰·비용 상한) | 모의만 | **실제 모델 결과 없음.** 실제 API는 한 번도 호출하지 않았다 |
| 사람 판정 | `atb annotate sample/agreement`, [절차](docs/annotation-guide.md) | 도구만 | **사람 레이블 0건 (미완)** |
| 기타 | — | — | 정제 전후 스캔 일치 검사, 그룹 키 확정, 사전 등록 문서 |

## v0.2 실제 도구 실행 (OWASP BenchmarkJava)

컨테이너 엔진이 필요하다. `docker` CLI와 그 현재 context를 쓰고, 다른 CLI는 `ATB_DOCKER`로 지정한다. 개발 기기에서는 Rancher Desktop의 moby(arm64, 6 vCPU, 12 GB)로 실행했다. 이미지는 digest로 고정해 공개 레지스트리에서 받고, 다시 배포하지 않는다. 스캔 컨테이너는 `--network none`으로 돈다. 네트워크를 쓰는 단계는 `atb fetch`, `atb tools fetch`, `atb deps resolve`뿐이다.

```bash
uv run atb fetch specs/datasets/owasp-benchmark-java.yaml                  # 3초
# T3/T2: 정제본 스캔 → 실행
uv run atb scan --tool semgrep --dataset specs/datasets/owasp-benchmark-java.yaml \
    --out scans/semgrep/benchmark-java.sarif                                # 44초
uv run atb run experiments/v0.2-semgrep-fp.yaml                            # 47초
# CodeQL (로컬 층)
uv run atb tools fetch                                                      # 678 MB, SHA-256 확인
uv run atb deps resolve --dataset specs/datasets/owasp-benchmark-java.yaml  # 20초, 잠금 파일과 대조
uv run atb scan --tool codeql --dataset specs/datasets/owasp-benchmark-java.yaml \
    --out scans/codeql/benchmark-java.sarif                                 # 약 3분
uv run atb run experiments/v0.2-codeql-fp.yaml                             # 46초
# T1
uv run atb t1 prepare --dataset specs/datasets/owasp-benchmark-java.yaml --out-dir scans/t1
T=data/cache/t1/owasp-benchmark-java/seed-20261130
for k in base revision composite; do
  uv run atb scan --tool semgrep --dataset specs/datasets/owasp-benchmark-java.yaml \
      --tree $T/$k --out scans/t1/$k.semgrep.sarif                         # 각 약 25초
done
for k in base composite; do
  uv run atb scan --tool codeql --dataset specs/datasets/owasp-benchmark-java.yaml \
      --tree $T/$k --out scans/t1/$k.codeql.sarif                          # 2.5~5분
done
uv run atb t1 run experiments/v0.2-t1-semgrep.yaml                         # 2초, 공개 층(Semgrep만)
uv run atb t1 run experiments/v0.2-t1-benchmark.yaml                       # 2초, 로컬 층(CodeQL 포함)
```

시간은 2026-11-30 개발 기기의 실측이다. 30분 상한은 **스캔 1회당**이다(CodeQL은 DB 생성과 분석 두 컨테이너의 합계). Docker를 재시작한 뒤 세 번째 새 clone 검증(HEAD `308096b`)에서는 모든 단계가 통과했다. 컨테이너는 한 번에 하나씩 돌렸고, 전체 소요는 36분이다. CodeQL 스캔은 정제본 694초, T1 base 785초, T1 구성적 세트 188초로, 같은 기기에서도 크게 달랐다. 첫 실행과 첫 새 clone 검증에서는 모두 30분 상한 안에 끝났다(CodeQL 구성적 세트 645초). **두 번째 새 clone 검증에서는 CodeQL 구성적 세트 분석이 30분 상한을 넘어 중단되었고, 그래서 그 검증의 `atb t1 run`도 실행되지 않았다.** 같은 VM에서 다른 작업(쿠버네티스 노드 컨테이너 등)이 함께 돌았고, Docker 데몬이 응답하지 않는 상태가 이어졌다. 원인을 하나로 확정하지는 못했다. 이 검증에서 시간 초과 시 컨테이너가 남는 문제를 찾았고, 지금은 이름으로 컨테이너를 종료한다.

**Semgrep CE + 자체 규칙 결과 (dev 단계, 그룹 5-겹 CV, 830건, 131 클러스터)**:

| 방법 | J | 누수 바닥값 J (도구 정보 0) | 우선순위 AP |
|---|---|---|---|
| fp-keep-all | 0.000 | 0.000 | — |
| fp-tool-level | 0.064 | 0.000 | 0.717 (`rk-level`) |
| fp-rule-prior | 0.333 | 0.290 | 0.890 |
| fp-feat-lr | 0.458 | 0.456 | 0.934 |
| 무작위 순서 | — | — | 약 0.74 (`rk-random`. 결과 순서가 설치마다 다른 정제 솔트에 따라 달라서 0.744~0.745) |

`fp-feat-lr`의 J 0.458은 도구 정보 0 대조군의 J 0.456과 거의 같다. 이 대조군도 결과의 CWE는 남기므로(`null-cwe-<CWE>`) 바닥값에는 범주별 TP 비율이라는 정당한 신호가 들어 있다. CWE 사전확률만 쓰는 `fp-rule-prior`의 바닥값이 0.290이다. 그래서 정확한 해석은 **"이 기준선은 범주 정보와 코드 유사도 위에 도구 고유 정보를 거의 더하지 못한다"**이다. 최근접 이웃 레이블 전이 J는 0.293이다. 숫자는 이 바닥값들과 함께 읽어야 한다. test 단계는 사전 등록 전이라 열지 않았다.

**T1 (Semgrep만, 공개 층, `v0.2-t1-semgrep.yaml`)**: 기본 결과 2,245건 중 정답 대응은 1,673쌍이다. Tracking Accuracy(짝 일치)는 dd-none 0.146, dd-exact 0.705, dd-loc-cwe 0.849, dd-fp(자체 지문) 0.966이다. 상태 일치율은 dd-loc-cwe만 0.854로 다르고 나머지는 같다. 섭동별로 보면 dd-exact는 줄 삽입·메서드 순서 변경에서 0.000이고, dd-loc-cwe는 메서드 순서 변경에서 0.000이다. Fingerprint Stability는 지문이 유지되어야 하는 섭동 5종에서 1.000이다. 지역 변수 이름 변경은 도구 구현에 따라 다르므로 따로 보고하며 0.770이다.

구성적 세트(파일당 케이스 2개)는 Semgrep만으로는 거의 판별력이 없다. Semgrep이 한 케이스에서 결과를 둘 이상 내는 일이 드물어 정답 축소율이 0.014이고, 모든 방법의 B³ F1이 0.993~1.000이다. 이 세트의 표는 순환적 위생 검사의 표와 **모든 지표에서 같다**. 두 번째 케이스를 수십 줄 뒤에 붙여 위치 휴리스틱을 시험하지 못하기 때문이다. 가까운 라인 배치, 다른 CWE 쌍, 합성 전후 결과 유지 검사는 v0.3에 넣는다(DESIGN §7.2).

**CodeQL**: 스캔과 T1/T3 실행을 끝까지 했다. 약관상 공유·배포가 금지된 도구이고, 정제·섭동한 로컬 사본에 돌리는 것이 허용 범위인지에 법적 해석이 남아 있다(⚖️, DESIGN §4.3). 그래서 CodeQL SARIF를 입력으로 쓴 실행은 **실행 전체가 로컬 층**이 된다. T3와 T1 모두 그렇다. 보고서 첫머리에 LOCAL TIER 경고가 붙고, `publishable.json`은 `manifest.json`만 공개 가능으로 둔다. 이 README에는 CodeQL을 입력으로 쓴 점수를 싣지 않는다. 결과 건수와 소요 시간 같은 재현용 운영 정보만 적는다(DESIGN §4.5-5).

## LLM 트리아지 (v0.2: 모의만)

- `fp-llm-0shot`은 결과와 정제된 코드 창(±12줄)으로 JSON 판정을 요청한다. 실험 파일의 `provider`가 `mock`이면 `examples/sample/llm/mock-responses.jsonl`에서 요청 해시로 응답을 찾는다. 이 파일은 `scripts/make_llm_fixture.py`의 **고정 규칙이 만든 것이고 모델 출력이 아니다.**
- 실제 호출(`provider: anthropic`)은 opt-in이다. 다섯 개의 **환경 변수**(`ATB_ALLOW_PAID_API=1`, `ANTHROPIC_API_KEY`, `ATB_LLM_MAX_CALLS`, `ATB_LLM_MAX_TOKENS`, `ATB_LLM_COST_CAP_USD`)를 셸에서 export해야 시작한다. `.env` 파일은 읽지 않는다. `.env_template`은 이름만 보여 준다. 실험 파일에는 `model`과 조회일을 적은 `prices: {input, output}`(USD/백만 토큰)이 반드시 있어야 한다.
- 상한은 **데이터 폴더 단위 누적**이다. 실제 호출은 모두 `<data_dir>/cache/llm/ledger.jsonl`에 기록되고, 실행을 시작할 때 이미 쓴 양을 합산한다. 호출 **전에** 예산을 검사한다. 한 실행의 호출·토큰·비용 합계는 `results.json`의 `llm_usage`에 남는다. 상한을 초기화하려면 원장 파일을 지운다.
- **이번 작업에서 실제 유료 API는 호출하지 않았다. 실제 모델 결과는 없다.** 실제 호출 경로는 가짜 HTTP 전송으로 요청 형식과 예산 차단만 테스트했다.
- BenchmarkJava에는 모의 응답이 없어서 LLM 방법을 실데이터에 돌리지 않았다.

## 명령

| 명령 | 하는 일 | 네트워크 | 컨테이너 |
|---|---|---|---|
| `atb fetch SPEC` / `atb verify SPEC` | 고정 데이터 내려받기·검증 / 재검증 | 사용 / 없음 | — |
| `atb normalize`, `sanitize`, `split`, `export-public` | SARIF 정규화, 정제, 분할, 공개 프로파일 | 없음 | — |
| `atb run EXPERIMENT [--phase dev\|test] [--data-dir D]` | T3 + T2 (+ LLM 방법) 채점과 보고서 | 없음 | — |
| `atb t1 prepare` / `atb t1 run` | T1 트리·기록 생성 / 채점 | 없음 | — |
| `atb scan --tool semgrep\|codeql --dataset D --out F [--tree DIR]` | 로컬 컨테이너에서 스캔 → SARIF + `.scan.json` | 없음 | 사용 |
| `atb tools fetch` | CodeQL 번들 내려받기·검증 | 사용 | — |
| `atb deps resolve --dataset D [--write-lock]` | Maven 의존성 받기, 잠금 파일과 대조 | 사용 (Maven Central) | 사용 |
| `atb annotate sample RUN --out F` / `atb annotate agreement A B` | 주석 양식 생성 / Cohen's κ | 없음 | — |
| `atb methods` | 방법 목록 | 없음 | — |

`atb run` 결과 폴더의 공유 가능 파일은 `publishable.json`에 적혀 있다. 정제된 소스(GPL 유래)는 `data/cache/`에만 둔다. 스캔 결과(`scans/`), 데이터(`data/`), 결과(`results/`), 주석 양식(`annotations/`)은 git에서 제외된다.

## 테스트와 CI

- `uv run pytest`: 오프라인 테스트만 돈다(TCP/UDP·DNS 차단 가드). 스캔 어댑터는 가짜 `docker` 실행 파일로, 실제 LLM 공급자는 가짜 전송으로 테스트한다.
- `uv run pytest -m network`: 네트워크 테스트(SARIF 스키마 내려받기)만 따로 돈다.
- `.github/workflows/ci.yml`은 Python 3.12/3.13/3.14에서 린트, 테스트, 샘플 재현 검사를 한다. 비밀값을 쓰지 않고, 도구·컨테이너를 실행하지 않는다.

## 무엇을 측정하나

| 과제 | 대표 지표 | 상태 |
|---|---|---|
| T3 오탐 판정 | Youden J, TPLR, FPRR, ECE | v0.1 구현, v0.2 실도구 실행 |
| T1 중복 제거 | B³ F1, Over-merge Rate, Tracking Accuracy, Fingerprint Stability | v0.2 구현·실행 (SAST만) |
| T2 우선순위 | nDCG@k, AP, Effort@Recall80 | v0.2 SAST 기준선. SCA·KEV는 v0.5 |
| 강건성·오염 | ΔJ, 암기 탐침 | 계획 (v0.5) |
| 운영 | 비용, 지연, 재현성 | 계획 (v0.3, 실제 모델 필요) |

지표 정의는 [DESIGN.md §6](DESIGN.md#6-평가-지표-정의).

## 데이터, 도구, 라이선스

저장소에 커밋된 데이터는 직접 만든 합성 샘플(`examples/sample/`, MIT)뿐이다. 그 안의 `t1/*.semgrep.sarif`는 실제 Semgrep CE가 그 합성 코드에서 낸 출력이다. 외부 데이터, 도구, 이미지, Maven 의존성은 포함하지 않고 배포하지 않는다.
- **Semgrep CE 엔진**: LGPL-2.1, 수정 없이 공식 이미지로 실행. 규칙은 이 프로젝트의 것(MIT)이다. Semgrep Registry 규칙은 사용 제한 때문에 쓰지 않는다.
- **CodeQL CLI**: GitHub CodeQL Terms and Conditions. 학술 연구와 OSI 라이선스 코드베이스 분석을 허용하고 공유·배포를 금지한다. 각자 `atb tools fetch`로 받는다. 쿼리 팩은 MIT다.

자세한 출처와 조건은 [NOTICE](NOTICE)와 [DESIGN.md §4](DESIGN.md#4-데이터셋-대상과-라이선스)에 있다.

## 비용

v0.2는 유료 API를 쓰지 않는다(비용 0). v0.3에서 실제 모델을 쓸 때의 추정치는 [DESIGN.md §7.3](DESIGN.md#73-실험-매트릭스와-비용-추정)에 있다(표준 가격 약 $700~$950, 토큰 수는 가정).

## 로드맵 요약

| 버전 | 내용 |
|---|---|
| v0.1 | 정제·분할, T3 규칙·통계 기준선, 결정론적 채점기 (완료, 사전 등록만 남음) |
| v0.2 | 실도구 스캔(Semgrep CE, CodeQL), T1·T2 기준선, LLM 인터페이스(모의), 주석 도구 (**현재**) |
| v0.3 | 실제 LLM 실행(opt-in), 가까운 라인 구성적 세트, SCA, Python·Juliet |
| v0.4 | 실제 OSS(CVEfixes) 약한 정답, 주석자 간 일치도 |
| v0.5 | 우선순위(전향적 KEV), 강건성과 오염 |
| v0.6~1.0 | 에이전트형 트리아지, 지표 동결, 기준 결과 공개 |

## 윤리와 안전

- 공개 OSS(OSI 라이선스)와 합성 테스트 코드만 정적으로 분석한다. 운영 중인 시스템, 원격 클러스터, 클라우드 계정에 요청을 보내지 않는다.
- 비공개 코드, 실제 기업 스캔 결과, 실제 사고 데이터는 받지 않는다. 익스플로잇이나 PoC를 만들지 않는다.
- 알려지지 않은 취약점을 우연히 발견하면 해당 프로젝트에 비공개로 보고한다([SECURITY.md](SECURITY.md)).
- 사용 제한이 있는 도구는 로컬 층으로 분리하고, 사용자가 각자 약관에 동의하게 한다.

## 기여

의견은 이슈로 환영한다. 기여자는 공개 자료만 사용한다는 클린룸 원칙([DESIGN.md §3.3](DESIGN.md#33-클린룸-원칙))에 동의해야 한다. 사람 주석 참여 방법은 [docs/annotation-guide.md](docs/annotation-guide.md)에 있다.

## 라이선스

이 저장소의 코드와 문서는 [MIT License](LICENSE)를 따른다. 외부 데이터셋, 규칙, 도구는 각자의 라이선스와 약관을 따르며 이 저장소에 포함되지 않는다([NOTICE](NOTICE)).
