# appsec-triage-bench

> **상태: v0.1 구현 중 (0.1.0).** 오탐 판정(T3)의 규칙·통계 기준선, 결정론적 채점기, 데이터 검증·정제·분할 파이프라인이 동작한다. 실제 분석 도구 실행(빌드·스캔), 중복 제거(T1), 우선순위(T2), LLM 방법은 아직 없다. 아래 ["v0.1에서 되는 것과 안 되는 것"](#v01에서-되는-것과-안-되는-것)을 먼저 본다. 설계는 [DESIGN.md](DESIGN.md)에 있다.

SAST와 SCA 결과의 **중복 제거, 우선순위, 오탐 판정** 방법을 공개 OSS와 공개 데이터셋으로 비교하는 재현 가능한 벤치마크.

- 입력: SARIF 2.1.0 (SAST). SCA 입력(OSV ID 체계)은 v0.3 계획
- 비교 대상: 규칙·통계 기반 트리아지 (v0.1) → LLM 기반 트리아지 (v0.3 계획)
- 원칙: 결정론적 채점, 버전과 시드 고정, 공개 데이터만, 오탐 감소(FPRR)와 **진짜 취약점 손실(TPLR)**을 항상 함께 보고, 가설은 test 세트를 열기 전에 사전 등록

## 빠른 시작

필요한 것: [uv](https://docs.astral.sh/uv/) 0.12 이상(0.12.19에서 확인), git. Python은 **3.12, 3.13, 3.14**를 지원한다(`.python-version`은 3.12). 해당 Python이 없으면 uv가 내려받는다.

```bash
git clone https://github.com/ch015/appsec-triage-bench.git
cd appsec-triage-bench
uv sync --locked                                   # uv.lock 그대로 설치
uv run pytest                                      # 오프라인 테스트 전체
uv run atb run experiments/sample-fp-rule.yaml     # 합성 샘플로 전체 파이프라인 실행 (dev 단계)
```

세 명령 모두 네트워크 없이 동작한다(`uv sync`가 패키지를 내려받는 것은 제외). 비밀값은 필요 없다. `.env_template`에는 나중 버전용 이름과 동작하지 않는 샘플값만 있다. 첫 실행 때 `data/secrets/sanitize-salt`(정제 ID용 무작위 값, git 제외)가 만들어진다.

`atb run`은 기본이 **dev 단계**다. dev 분할 안에서 그룹 5-겹 교차 검증만 하고 test는 채점하지 않는다. test 채점(`--phase test`)은 실험 파일에 사전 등록 파일과 그 SHA-256이 고정되어 있을 때만 된다. 샘플에는 시연용 사전 등록 파일(`examples/sample/PREREG-SAMPLE.md`)이 있어서 `uv run atb run experiments/sample-fp-rule.yaml --phase test`도 동작한다.

샘플 dev 단계 출력 일부(`results/<run_id>/report.md`):

```
| method | FPRR | TPLR | J | J 95% CI | MCC | Precision@keep | Brier | ECE |
|---|---|---|---|---|---|---|---|---|
| fp-keep-all | 0.000 | 0.000 | 0.000 | [0.000, 0.000] | N/A | 0.527 | N/A | N/A |
| fp-tool-level | 0.614 | 0.204 | 0.410 | [0.324, 0.544] | 0.418 | 0.696 | N/A | N/A |
| fp-rule-prior | 0.795 | 0.633 | 0.163 | [0.084, 0.292] | 0.179 | 0.667 | 0.241 | 0.028 |
| fp-feat-lr | 1.000 | 0.102 | 0.898 | [0.853, 0.955] | 0.898 | 1.000 | 0.068 | 0.104 |

## Leakage floor (J without any tool signal)
| null tool + fp-feat-lr | 0.474 | 0.943 | 0.469 |
| nearest-neighbour label transfer (per test case) | 1.000 | 1.000 | 0.000 |
```

**이 수치는 합성 데이터와 가상의 도구(`fixture-sast`)에 대한 것이다.** 파이프라인이 도는지 보여 줄 뿐, 실제 도구나 방법의 성능과는 무관하다. 합성 샘플은 템플릿이 단순해서 코드 유사도만으로 레이블이 옮겨 간다(최근접 이웃 J = 1.0). 그래서 `fp-feat-lr`의 J 0.898 중 약 0.47은 도구 정보 없이도 얻는 값(누수 바닥값)이다. 모든 보고서는 이 바닥값을 함께 적는다. 같은 커밋에서 다시 실행하면 `results.json`과 `report.md`가 바이트 단위로 같다. 샘플 test 단계의 핵심 수치는 `tests/golden/`에 고정되어 있어 바뀌면 테스트가 실패한다.

## v0.1에서 되는 것과 안 되는 것

| 구분 | 되는 것 (구현·테스트됨) | 안 되는 것 (미구현) |
|---|---|---|
| 데이터 | `atb fetch`: 고정 URL에서 내려받고 파일·트리 SHA-256 검증(아카이브 경로 탈출 차단). OWASP Benchmark Java 1.2(커밋 `10dfcc54`), SARIF 스키마, CWE 4.21 명세 | BenchmarkPython, Juliet, CVEfixes, GHSA/KEV/EPSS 스냅샷 |
| 빌드·스캔 | — | `atb build`, `atb scan`, 도구 Dockerfile. **SARIF는 사용자가 직접 만들어 넣어야 한다** |
| 정규화 | SARIF 2.1.0 → Finding JSONL. level/rank 기본값 절차(§3.27.10, §3.27.25), 규칙·taxa·태그의 CWE 추출, 변환 손실 집계, 공식 스키마 검증(스키마를 받아 둔 경우) | SCA 결과 어댑터, 확장(extension) 규칙 해석 |
| 정답 | Benchmark CSV 매칭(TP/FP/incidental/out-of-scope), 데이터셋별 CWE 대응표, CWE 계층(ChildOf) 기반 같은 범주 판정 | 수정 커밋 기반 약한 정답, 사람 레이블, SCA 오라클 |
| 정제·분할 | 라인 보존 정제(주석 공백화, 테스트명 → 같은 길이의 비밀 솔트 불투명 ID, 서블릿 범주 경로, 진단 메시지 문자열만. 프로토콜 상수는 보호), 바뀐 문자열 리터럴 목록, 단서 자동 탐지, 정적 서명 기반 그룹 분할(범주별 TP 비율 층화), 근접 중복 병합, 누수 진단(최근접 이웃 레이블 전이) | 정제본 컴파일 검사, 정제 전후 스캔 결과 일치 검사, 섭동 세트 |
| 방법 | `fp-keep-all`, `fp-tool-level`, `fp-rule-prior`, `fp-feat-lr` | `fp-multi-tool`, 모든 LLM 방법(`fp-llm-*`), T1 `dd-*`, T2 `rk-*` |
| 채점·통계 | §6.1 지표 전부(FPRR, TPLR, J, MCC, Precision@keep, Brier, ECE, Constrained FPRR, Triage Cost), 범주별 macro, 클러스터 부트스트랩 CI, 쌍체 부트스트랩·순열 검정, Holm 보정. dev 단계(그룹 k-겹 교차 검증)와 사전 등록 해시가 있어야 열리는 test 단계. 도구 정보 0 대조군(누수 바닥값) | T1·T2·운영 지표, TOST, 검정력 계산 |
| 산출물 | `results.json`(결정론), `report.md`, `manifest.json`, `publishable.json`(공유 가능 파일 목록), SARIF 공개 프로파일 변환(절대 경로 상대화·실패 처리)과 데이터셋 전체 소스 대비 n-gram 잔존 검사 | HTML 보고서, 실제 사전 등록 문서(`prereg/`) |

LLM·클라우드 호출은 v0.1에 **없다.** v0.3에서 넣을 때도 실제 호출은 opt-in(환경 변수)으로 두고 비용 상한을 설정해야 동작하게 한다(DESIGN §7.3).

## 실제 데이터로 돌리기 (OWASP Benchmark Java)

```bash
uv run atb fetch specs/datasets/owasp-benchmark-java.yaml          # 약 11 MB, data/ 아래(커밋 안 함)
uv run atb sanitize --dataset specs/datasets/owasp-benchmark-java.yaml \
    --spec specs/sanitize/benchmark-java.yaml --out data/sanitized/benchmark-java
    # 별칭(불투명 ID → 테스트명)은 data/sanitized/benchmark-java.alias.json (정제본 폴더 밖)
uv run atb split --dataset specs/datasets/owasp-benchmark-java.yaml \
    --sanitize specs/sanitize/benchmark-java.yaml --groups specs/groups/benchmark-java.yaml \
    --out data/splits/benchmark-java.json
```

2026-11-29에 위 단계를 실제로 실행한 결과는 다음과 같다(구현 리뷰 반영 후).
- fetch: 4초, 해시 일치.
- sanitize: 2,740개 파일, 엄격 단서 0건, 라인 수 불일치 0건이다. 문자열 규칙이 바꾼 리터럴은 22종 2,502건이고 모두 진단 메시지와 `"BenchmarkTest"` 접두어다. `"X-XSS-Protection"`은 바뀌지 않는다.
- split: 약 20초. 기본 그룹 347개, 근접 중복 병합 후 320개(dev 156 / test 164)이고 dev 1,378건 / test 1,362건으로 나뉘었다. 범주별 dev/test TP 비율 차이는 최대 0.086(ldapi)이고, 분할을 가로지르는 근접 중복 쌍은 0이다. 최근접 이웃 레이블 전이 J는 0.385로, **코드 유사도만으로도 레이블이 상당히 옮겨 간다.** 실제 결과는 이 값과 함께 읽어야 한다.

자세한 수치는 [DESIGN.md §13](DESIGN.md#13-로드맵)의 v0.1 진행 상황에 있다.

`atb run experiments/v0.1-fp-rule.yaml`은 `scans/spotbugs-fsb/benchmark-java.sarif`가 있어야 돈다(없으면 이 절을 가리키는 오류를 낸다). 이 실험 파일에는 사전 등록 해시가 없으므로 `--phase test`는 거부된다. v0.1은 SpotBugs + Find Security Bugs를 실행하지 않으므로, 이 파일은 사용자가 Benchmark를 빌드하고 스캔해서 만들어야 한다. 이 저장소에서는 아직 실제 SARIF로 실행해 보지 않았다. 그래서 실제 도구 결과에 대한 수치도 없다.

## 명령

| 명령 | 하는 일 | 네트워크 |
|---|---|---|
| `atb fetch SPEC` | 고정 데이터 내려받기 + SHA-256 검증 | 사용 |
| `atb verify SPEC` | 받아 둔 데이터 재검증 | 없음 |
| `atb normalize SARIF... --out F.jsonl [--schema S]` | SARIF → Finding JSONL | 없음 |
| `atb sanitize --dataset D --spec S --out DIR` | 정제 + 단서 탐지(엄격 단서가 있으면 종료 코드 1) | 없음 |
| `atb split --dataset D --sanitize S --groups G --out F.json` | 그룹 분할 + 근접 중복 검사 | 없음 |
| `atb export-public SARIF --out F [--sources-dir DIR]` | 공개 프로파일 변환 + 잔존 검사 | 없음 |
| `atb run EXPERIMENT [--phase dev\|test] [--data-dir D]` | 정규화 → 정답 → 정제 → 분할 → 트리아지 → 채점 → 보고서. 기본 dev 단계, test는 사전 등록 해시 필요 | 없음 |
| `atb methods` | v0.1 방법 목록 | 없음 |

`atb run`은 `results/<run_id>/`에 `results.json`, `report.md`, `manifest.json`, `publishable.json`, `findings.jsonl`, `gold.jsonl`, `split.json`, `views.sample.json`, `decisions/*.jsonl`, `public/`을 쓴다. 공유해도 되는 파일은 `publishable.json`의 `publishable` 목록뿐이다. `findings.jsonl`(도구 메시지가 코드를 인용할 수 있음), `gold.jsonl`, `split.json`은 로컬 전용이다. 정제된 소스(GPL 유래)는 결과 폴더가 아니라 `data/cache/`에 둔다.

`run_id`는 단계, 입력 파일 **내용**의 해시(실험, 명세, SARIF, 스키마, CWE XML, 사전 등록, `uv.lock`), 검증된 데이터 해시, 패키지 코드 해시로 정해진다. 경로 표기(상대/절대)와 정제 솔트에는 영향을 받지 않는다. 실행 시각, 플랫폼, git 커밋, 설치된 전체 패키지 버전, 솔트의 해시는 `manifest.json`에만 기록한다. 호스트 이름, 사용자 이름, 절대 경로(작업 폴더 밖 파일은 `external:<파일 이름>`)는 기록하지 않는다.

## 테스트와 CI

- `uv run pytest`: 오프라인 테스트만 돈다. 가드가 TCP/UDP 연결·전송과 DNS 해석을 막는다. fixture는 모두 직접 만든 합성 데이터다. `tests/test_impl_review.py`는 구현 리뷰 지적마다 하나씩 둔 회귀 테스트다.
- `uv run pytest -m network`: 네트워크 테스트(SARIF 스키마 내려받기 1건)만 따로 돈다.
- `.github/workflows/ci.yml`은 Python 3.12/3.13/3.14에서 린트, 테스트, fixture 재생성 검사, 샘플 2회 실행 바이트 비교를 한다. 비밀값을 쓰지 않는다.

## 무엇을 측정하나 (전체 계획)

| 과제 | 질문 | 대표 지표 | 상태 |
|---|---|---|---|
| 오탐 판정 | 결과별 TP/FP 판정이 정확한가? FP를 줄이면서 TP를 얼마나 잃는가? | Youden J, TP Loss Rate, FP Reduction Rate, ECE | **v0.1 구현** |
| 중복 제거 | 도구 간·개정본 간·ID 간 같은 문제를 올바르게 묶는가? | B³ F1, Over-merge Rate, Tracking Accuracy | v0.2 계획 |
| 우선순위 | 진짜(또는 실제 악용된) 취약점이 목록 앞에 오는가? | nDCG@k, AP, Effort@Recall80 | v0.5 계획 |
| 강건성·오염 | 단서를 지우고 변형해도, 컷오프 이후 취약점에서도 성능이 유지되는가? | ΔJ, 암기 탐침 적중률 | v0.5 계획 |
| 운영 | 비용, 지연, 재현성은? | Cost/1k findings, Latency p95, Run-to-run Agreement | v0.3 계획 |

지표 정의는 [DESIGN.md §6](DESIGN.md#6-평가-지표-정의), 가설과 판정 규칙은 [§2.1](DESIGN.md#21-가설과-사전-등록).

## 데이터와 도구 (계획 포함)

- SAST 정답: OWASP Benchmark Java 1.2(**v0.1**, 내려받기·검증·정답 매칭 구현). Python 0.1, Juliet 1.3, CVEfixes, post-cutoff GHSA 세트는 계획.
- SCA 정답: GitHub Advisory Database(OSV 형식), CISA KEV(계획).
- 분석 도구 층(계획): 공개 층은 SpotBugs + Find Security Bugs, Bandit, OSV-Scanner, Trivy, Grype, OWASP Dependency-Check이다. 로컬 층은 CodeQL CLI, Opengrep 규칙이다. pip-audit는 오프라인 모드가 없어 탐색적 결과로만 쓴다. Semgrep 레지스트리 규칙은 v0.x에서 쓰지 않는다.

대상 코드, 외부 데이터, 분석 도구는 **저장소에 포함하지 않고 배포하지도 않는다.** 저장소에 커밋된 데이터는 직접 만든 합성 샘플(`examples/sample/`, MIT)뿐이다. 출처와 라이선스는 [NOTICE](NOTICE)와 [DESIGN.md §4](DESIGN.md#4-데이터셋-대상과-라이선스)에 있다.

## 비용 (추정치)

v0.1은 유료 API를 쓰지 않는다(비용 0). v0.3 LLM 실험의 API 비용은 상용 모델 3개 기준으로 추정했다. 표준 가격 약 **$700~$950**, Batch 약 $350~$470이다(2026-11-29 단가, 토큰 수는 가정). v0.1 파일럿 측정 뒤 갱신한다. [DESIGN.md §7.3](DESIGN.md#73-실험-매트릭스와-비용-추정)을 참조한다.

## 로드맵 요약

| 버전 | 내용 |
|---|---|
| v0.1 | OWASP Benchmark Java, 단서 정제와 그룹 분할, 오탐 판정 규칙·통계 기준선, 결정론적 채점기 (**진행 중**: 스캔 연동, 그룹 키 확정, 사전 등록이 남음) |
| v0.2 | 중복 제거(구성적 섭동, 합성 다중 취약 세트), Python·Juliet 추가 |
| v0.3 | LLM 트리아지 방법, SCA(GHSA 오라클, 오프라인 DB 스냅샷) |
| v0.4 | 실제 OSS(CVEfixes) 약한 정답, 빌드 파일럿, 주석자 간 일치도 |
| v0.5 | 우선순위(전향적 KEV), 강건성과 오염(post-cutoff 세트, 암기 탐침) |
| v0.6~0.9 | 에이전트형 트리아지, 제출 형식, 지표 동결 |
| v1.0 | 벤치마크 사양 동결과 기준 결과 공개 |

## 윤리와 안전

- 공개 OSS(OSI 라이선스)와 합성 테스트 코드만 정적으로 분석한다. 운영 중인 시스템에 요청을 보내지 않는다.
- 비공개 코드, 실제 기업 스캔 결과, 실제 사고 데이터는 받지 않는다.
- 익스플로잇이나 PoC를 만들지 않는다.
- 고정 커밋에서 알려지지 않은 취약점을 우연히 발견하면 해당 프로젝트의 보안 정책에 따라 비공개로 보고하고, 수정 전까지 결과에서 뺀다([SECURITY.md](SECURITY.md)).
- 사용 제한이 있는 도구와 규칙은 로컬 층으로 분리하고, 사용자가 각자 약관에 동의하게 한다.

자세한 내용은 [DESIGN.md §11](DESIGN.md#11-윤리와-안전).

## 기여

설계와 구현에 대한 의견은 이슈로 환영한다. 기여자는 공개 자료만 사용한다는 클린룸 원칙([DESIGN.md §3.3](DESIGN.md#33-클린룸-원칙))에 동의해야 한다. 서드파티 데이터는 재배포가 라이선스상 확실할 때만 커밋하고 NOTICE에 출처를 적는다. 그렇지 않으면 `specs/datasets/`에 내려받기 명세(URL + SHA-256)를 추가한다. v0.4에서 독립 주석자를 공개 모집할 예정이다.

## 라이선스

이 저장소의 코드와 문서는 [MIT License](LICENSE)를 따른다. 외부 데이터셋, 규칙, 도구는 각자의 라이선스와 약관을 따르며 이 저장소에 포함되지 않는다([NOTICE](NOTICE)).
