# appsec-triage-bench 설계 문서 (DESIGN.md)

- 상태: **설계 v1 + v0.2 구현 (패키지 0.2.0)**. 독립 검토 반영본. 구현된 범위와 남은 범위는 §13의 v0.1·v0.2 "진행 상황"에 적는다. 구현이 설계와 다른 곳은 해당 절에 "(v0.1 구현)" 또는 "(v0.2 구현)"으로 표시한다.
- 작성일: 2026-11-29 (v0), 개정 2026-11-29 (v1), v0.1 구현 반영 2026-11-29
- 라이선스: MIT (본 저장소의 코드와 문서. 외부 데이터, 규칙, 도구는 각자의 라이선스와 약관을 따른다. §4 참조)

> **사실 확인 표기 규칙**
> - ✅ **확인**: 1차 출처(저장소 LICENSE 파일, GitHub API 메타데이터, 표준 원문, 공식 문서)를 작성일 기준으로 직접 확인함. 확인 방법은 §14 "사실 확인 로그"에 기록.
> - 🔶 **부분 확인**: 2차 출처(검색 결과 요약, 보도, 서드파티 문서)로만 확인했거나 1차 출처의 일부만 읽음. 구현 전에 1차 출처로 다시 확인해야 함.
> - ⚠️ **미확인**: 일반 지식이나 추정에 기반함. 구현 전에 확인해야 함.
> - ⚖️ **법적 해석 필요**: 사실은 확인했지만 적용 방식이 법적 해석에 달려 있음. 이 문서는 법률 자문이 아님.

---

## 0. 한 줄 요약

SAST(정적 분석)와 SCA(의존성 취약점 분석) 도구가 낸 결과(SARIF 2.1.0, OSV)를 대상으로, **중복 제거(dedup), 우선순위(prioritization), 오탐 판정(false-positive triage)** 방법이 얼마나 정확하고 얼마나 위험한지(진짜 취약점을 숨기는지)를 결정론적으로 측정하는 공개 벤치마크다. **규칙 기반 트리아지와 LLM 기반 트리아지**를 같은 입력, 같은 정답, 같은 채점기로 비교한다.

## 1. 배경과 동기

- SAST/SCA 도구는 결과를 많이 낸다. 같은 문제를 여러 도구가 다른 ID로 보고하고(도구 간 중복), 같은 문제가 커밋마다 다시 보고되고(시점 간 중복), 상당수는 오탐이다. 운영 팀의 실제 비용은 탐지보다 **트리아지**에서 발생한다.
- 표준은 있다. SARIF 2.1.0은 결과 매칭을 위한 `fingerprints`(§3.27.16), `partialFingerprints`(§3.27.17), `baselineState`(§3.27.24), `suppressions`(§3.27.23), `rank`(§3.27.25)를 정의하고, 규범 부록 Appendix B에서 결과 관리 시스템의 지문 구성 방법을 권고한다 ✅. OSV는 `aliases`/`upstream`/`related`로 취약점 ID 간 관계를 정의한다 ✅. 그러나 **이 필드들을 이용한 트리아지 방법의 품질을 공개적으로, 재현 가능하게 비교하는 기준**은 부족하다. ⚠️ 미확인: 체계적 문헌 조사 전이다(§3.4, v0.1 과제).
- LLM으로 SAST 오탐을 줄이려는 연구가 2024~2026년에 늘었다(§3.4) ✅(arXiv 초록). 연구마다 데이터셋, 도구, 지표가 달라 서로 비교하기 어렵다. **"오탐을 줄이다가 진짜 취약점을 얼마나 버렸는가"**(TP 손실)는 논문마다 다르게 다룬다 ✅(본문 확인, §3.4).
  - 2506.16899는 TP 손실 0을 1차 기준으로 둔다.
  - 2601.18844는 머리 수치로 FP 94~98% 제거를 내세우지만, 같은 설정에서 실제 버그의 12~25%를 버린다.
  - 2510.02534는 양성 클래스 해석이 본문 안에서 엇갈린다.
- 공개 벤치마크는 정답 누출과 오염에 취약하다. OWASP Benchmark Java 소스에는 `@WebServlet(value = "/pathtraver-00/BenchmarkTest00001")`처럼 **범주(=CWE)가 코드 안에 직접 들어 있다** ✅. Juliet에는 `bad()`/`good()` 함수명과 `FLAW`/`FIX` 주석이 있고, 머리 주석에 CWE와 BadSource/GoodSink까지 적혀 있다 ✅(원본 확인, §4.1). Juliet에서 F1 > 99%를 보고한 연구도 있다(arXiv 2411.03079 초록 ✅). 같은 분야(actionable warning 식별)에서 **데이터 누출과 중복이 성능을 과대평가하게 만든 사례**도 보고되어 있다(Kang, Aw, Lo, ICSE 2022 ✅ 초록). 단서, 오염, 분할 누수를 통제하지 않은 평가는 믿기 어렵다.

## 2. 연구 질문 (Research Questions)

| ID | 질문 | 1차 지표(§6) |
|---|---|---|
| **RQ1 중복 제거** | (a) 도구 간, (b) 시점 간 SAST 중복을 얼마나 정확히 묶는가? 서로 다른 문제를 잘못 합쳐(over-merge) 취약점을 숨기는 비율은 얼마인가? (c) SCA에서 **도구가 낸 ID·패키지 표기만으로** 중복을 얼마나 정확히 묶는가? 정규 ID 오라클과의 차이는 얼마인가? | (a) B³ F1, Over-merge Rate / (b) Tracking Accuracy / (c) Pairwise Recall, Over-merge Rate |
| **RQ2 오탐 판정** | 결과별 TP/FP 판정은 얼마나 정확한가? FP를 줄이는 대가로 TP를 얼마나 잃는가? | Youden J(=FPRR − TPLR), TPLR, Constrained FPRR |
| **RQ3 우선순위** | 결과 목록을 정렬했을 때 진짜(또는 실제 악용된) 취약점이 얼마나 앞에 오는가? | nDCG@k(SAST), AP(SCA) |
| **RQ4 규칙 vs LLM** | 규칙 기반 방법과 LLM 기반 방법(여러 방식)은 정확도, 위험(TP 손실), 비용, 지연, 재현성, 보정(calibration)에서 어떻게 다른가? | 위 지표 + Cost/1k findings, Latency p95, Run-to-run Agreement, ECE |
| **RQ5 강건성·오염** (v0.5+) | 의미 보존 변형, 처음 보는 템플릿·CWE, **모델 학습 컷오프 이후** 공개된 취약점에서도 성능이 유지되는가? 모델별 암기 정도는 얼마인가? | ΔJ(원본 → 섭동, pre → post-cutoff), 암기 탐침 적중률 |

### 2.1 가설과 사전 등록

**사전 등록 절차**

1. 가설, 1차 지표, 판정 규칙, 분석 계획을 `prereg/hypotheses-vX.md`에 적는다.
2. **test 세트를 처음 평가하기 전에** 그 파일의 SHA-256을 서명된 git 태그(`prereg-vX`)로 고정한다. 저장소를 공개한 뒤에는 OSF **Registrations**에도 등록한다. OSF 조건은 이용 약관(2026-11-15 갱신)과 도움말로 확인했다 ✅.
   - **(v0.1 구현, I-05)** `atb run`의 기본은 **dev 단계**(dev 안 그룹 k-겹 교차 검증, test 미채점)다. `--phase test`는 실험 파일의 `prereg: {path, sha256}`가 있고 파일 해시가 맞을 때만 실행되며, 그 해시를 `results.json`과 `manifest.json`에 기록한다. 서명된 git 태그와 OSF 등록은 실제 사전 등록 때 한다(아직 없음).
   - 계정은 무료다. 등록에 따로 요금이 있다는 문구는 없었다.
   - 등록은 최대 4년까지 비공개(embargo)로 둘 수 있다. 공개한 등록은 다시 비공개로 돌릴 수 없다.
   - 등록은 삭제할 수 없고 철회(withdraw)만 된다. 철회해도 기본 메타데이터와 철회 사유가 남는다.
   - OSF "Projects"는 2026-11-16부터 비활성화된다. 약관은 사전 등록에 Registrations 워크플로를 쓰라고 한다.
   - 그래서 사전 등록은 git 태그(1차)와 OSF Registration(공개 후)의 두 곳에 남긴다. 확증 가설의 test 평가는 git 태그를 고정한 뒤에만 하고, 보고서에는 태그 시각과 OSF 등록 시각을 함께 적는다.
3. 보고서의 모든 결과는 **확증적(confirmatory, 사전 등록)** 또는 **탐색적(exploratory)**으로 표시한다. 사전 등록 이후 바꾼 분석은 탐색적이다.

**가설** (판정 기준의 기본값: α = 0.05, 95% CI는 §6.5의 클러스터 부트스트랩, 다중 비교는 Holm 보정. 동등성은 TOST)

| ID | 가설 | 1차 지표 | 판정 규칙 | 구분 |
|---|---|---|---|---|
| H1a | 시점 간 추적에서, SARIF `partialFingerprints`를 쓰는 `dd-fp`가 위치 기반 `dd-exact`보다 정확하다. 라인 이동 섭동에서 그 차이가 가장 크다 | Tracking Accuracy (라인 이동 섭동 하위 집합) | `dd-fp − dd-exact` ≥ 0.10이고 95% CI 하한 > 0이면 지지 | 확증 |
| H1b | 도구 간 dedup에서 LLM 쌍 판정 `dd-llm-pair`는 `dd-loc-cwe`보다 B³ F1을 올리지만 Over-merge Rate도 올린다 | B³ F1, Over-merge Rate (§5.2a 독립 정답 세트) | 두 차이가 모두 양수이고 각 95% CI 하한 > 0이면 지지 | 확증(v0.3) |
| H2 | SCA에서 **도구가 보고한 ID와 alias만** 쓰는 `dd-tool-alias`는 오라클 대비 중복 쌍을 5% 이상 놓친다(도구마다 alias 보고 범위가 다르기 때문) | Pairwise Recall | Recall의 95% CI 상한 < 0.95이면 지지, 하한 ≥ 0.95이면 기각 | 확증(v0.3) |
| H3 | 누수를 통제한 그룹 분할(§5.6)에서, LLM 0-shot 판정(`fp-llm-0shot`)의 Youden J는 규칙 사전확률 기준선(`fp-rule-prior`)과 동등하다 | J | TOST, 동등성 한계 \|ΔJ\| ≤ 0.05 | 확증 |
| H3b | 문맥을 준 LLM(`fp-llm-ctx`)은 `fp-rule-prior`보다 J가 높다 | J | ΔJ ≥ 0.05이고 95% CI 하한 > 0이면 지지 | 확증 |
| H4 | 비슷한 FPRR(±0.05)에서 LLM 판정의 TPLR은 규칙 기반보다 높다. `review` 출력을 허용하면 그 격차가 절반 이하로 줄어든다 | TPLR | 첫 부분: ΔTPLR > 0이고 CI 하한 > 0. 둘째 부분: review 허용 시 ΔTPLR ≤ 원래 ΔTPLR/2 | 확증 |
| H5 | 전향적 시점 분할(§5.5)에서 EPSS 정렬이 CVSS 정렬보다 KEV 신규 등재 취약점을 앞에 둔다 | AP | ΔAP > 0이고 95% CI 하한 > 0이면 지지. 양성 수가 사전 계산한 최소치(§6.5)에 못 미치면 **판정 보류**(탐색적으로만 보고) | 확증(v0.5) |
| H6 | 모델 컷오프 이후 공개 세트에서 LLM 방법의 J는 컷오프 이전 세트보다 낮다 | ΔJ(pre − post) | ΔJ > 0이고 CI 하한 > 0이면 지지 | 탐색(v0.5) |

- 효과 크기 기준(0.05, 0.10)은 v0.1 dev 세트의 분산을 보고 사전 등록 시점에 확정한다. 확정 후에는 바꾸지 않는다.

## 3. 범위와 비범위

### 3.1 범위 (In scope)

- **트리아지 과제 세 가지**
  - T1 중복 제거: (a) 도구 간(cross-tool), (b) 시점 간(cross-revision, 같은 도구의 개정본 간 결과 추적), (c) SCA 식별자 간(CVE/GHSA/생태계 ID).
  - T2 우선순위: 결과 목록 정렬. SAST(TP 여부와 CWE 등급)와 SCA(실제 악용 여부) 각각.
  - T3 오탐 판정: SAST 결과별 TP/FP/보류. SCA는 v0.1~v0.5에서 **버전 판정 오탐**(영향 범위 밖 버전인데 보고된 결과)만 다룬다. 도달 가능성(reachability) 판정은 v0.6+.
- **입력 형식**: SAST는 SARIF 2.1.0(Errata 01 포함본) ✅. SCA는 OSV 스키마 ID 체계(작성일 최신 1.9.2) ✅를 기준으로 하고, 도구 고유 JSON은 어댑터로 내부 모델로 바꾼다.
- **언어 (단계적)**: v0.1 Java(OWASP Benchmark Java), v0.2 Python(BenchmarkPython), v0.2~0.3 Juliet(CWE 부분집합), v0.4 실제 OSS(CVEfixes 기반, 빌드 없이 분석 가능한 범위). SCA는 v0.3부터 npm, PyPI, Maven.
- **트리아지 방법**: (a) 본 프로젝트의 규칙·통계 기준선, (b) LLM 기반 방법(여러 방식), (c) 라이선스가 허용하는 외부 오픈소스 트리아지 도구(어댑터, 선택).
- **평가**: 결정론적 채점기(정답 대비). LLM 심사(LLM-as-judge)는 핵심 지표에 쓰지 않는다.

### 3.2 비범위 (Out of scope)

- **SAST/SCA 도구 자체의 탐지 성능 순위표.** 도구 결과는 트리아지의 입력일 뿐이다. 도구별 TPR/FPR은 입력 특성 기술용으로만 보고한다.
- 자동 수정(autofix) 생성과 수정 품질 평가.
- DAST, IAST, 컨테이너 OS 패키지 스캔, 시크릿 스캔, IaC 스캔(v1.0 이후 후보).
- 운영용 트리아지 제품 제공. 기준선은 벤치마크용이다.
- LLM 파인튜닝. 외부 기여자가 파인튜닝한 모델을 제출하는 것은 허용한다.
- **비공개 코드, 기업 코드, 실제 운영 시스템의 스캔 결과, 실제 사고 데이터.** 공개 OSS와 합성 테스트 코드만 쓴다(§11).
- 동적 실행이 필요한 검증(익스플로잇 작성, PoC 실행). 정답은 정적 자료(데이터셋 레이블, 공개 권고, 수정 커밋, 사람 레이블)에서만 만든다.
- **분석 도구나 도구가 든 컨테이너 이미지의 배포.** Dockerfile만 배포하고, 이미지는 사용자가 직접 빌드한다(§4.5). (v0.2 구현: 자체 Dockerfile 대신 도구 배포처의 **공식 이미지를 digest로 고정해 각 사용자가 pull**한다. 이 저장소는 어떤 이미지도 만들거나 배포하지 않는다.)

### 3.3 클린룸 원칙

- 공개 표준(SARIF, OSV, CWE, CVSS, CSAF/OpenVEX), 공개 도구, 공개 데이터셋, 일반 지식만 사용한다.
- 특정 조직의 내부 트리아지 규칙, 비공개 결과, 비공개 코드는 참조하지 않는다. 기여 가이드(CONTRIBUTING, v0.1)에 같은 원칙을 쓰고 기여자에게 확인을 받는다.
- 배포 제한이 있는 규칙과 데이터(Semgrep 레지스트리 규칙, Commons Clause 규칙, GPL 테스트 코드 등)는 복사하지 않고 고정 버전과 링크로만 참조한다(§4.5).

### 3.4 관련 연구와 도구 (조사 출발점)

| 구분 | 항목 | 내용 | 확인 |
|---|---|---|---|
| 표준 | SARIF 2.1.0 Plus Errata 01 | OASIS Standard incorporating Approved Errata, 2023-08-28. 기반 문서 OASIS Standard 2020-03-27. Appendix B (Normative) "Use of fingerprints by result management systems": 지문에 도구 이름, 규칙 ID, 분석 대상 파일 경로를 쓰라고 권고(SHOULD)하고, 절대 라인 번호는 쓰지 말라고 권고(SHOULD NOT)한다 | ✅ (원문) |
| 표준 | OSV Schema | 1.9.2 (2026-10-13). `aliases`는 대칭·전이로 "should be considered", `upstream`은 전이·비대칭, `related`는 대칭·비전이 | ✅ (원문, 스키마 JSON) |
| 표준 | CVSS v4.0 | 명세 문서 "Document Version: 1.2". Version History: 2023-11-01 v1.0 Initial Publication, 2023-11-09 v1.1, 2024-06-18 v1.2 | ✅ (보강, 원문 HTML) |
| 표준 | EPSS | 작성일 최신 **EPSS v5 (v2026.06.15)**, 2026-06-15부터 게시. 이전 v4 (v2025.03.14), 2025-03-17부터. 무료, 등록 불필요, 출판·제품에 쓸 때 출처 표시 요청. 과거 일자 점수는 2021-04-14부터 제공 | ✅ (FIRST 원문) |
| 표준 | CISA KEV | CC0 1.0 (`cisagov/kev-data`). EPSS FAQ에 따르면 공개 CVE의 약 0.5% | ✅ |
| 표준 | CWE | **CWE 5.0 / Schema 8.0, 2026-10-28 발표.** 같은 날 Schema 7.x 사용자를 위한 병행 릴리스 **CWE 4.21** 발표 | ✅ (MITRE 뉴스 원문) |
| 표준 | CSAF 2.x, OpenVEX | VEX(영향 없음 선언) 표현. 오탐 판정 결과의 출력 형식 후보 | OpenVEX spec CC0-1.0 ✅, CSAF 저장소는 OASIS IPR(Non-Assertion Mode) ✅ |
| 벤치마크 | OWASP Benchmark (Java 1.2, Python 0.1) | 테스트 케이스별 정답 CSV. 공식 점수는 Youden 지수(TPR − FPR)를 0~100으로 정규화한 값 | ✅ (§4.1, OWASP 점수 페이지) |
| 벤치마크 | NIST SARD Juliet 1.3 | C/C++ #112, Java #111. 둘 다 미국 내 저작권 비대상 + 해외 권리 CC0 1.0 | ✅ (SARD 원문) |
| 데이터셋 | CVEfixes v1.0.8 | 수정 커밋 기반 취약점 데이터. 2024-07-23까지의 CVE. 코드 MIT, 데이터 CC BY 4.0 | ✅ (README) |
| 데이터셋 | GitHub Advisory Database | OSV 형식, CC-BY-4.0, `github-reviewed`/`unreviewed` 구분 | ✅ |
| 도구 | Microsoft SARIF SDK / Multitool | MIT. `docs/multitool-usage.md`에 따르면 `match-results-forward`가 "Match Results run over run to identify New, Absent, and Unchanged Results"를 한다 → 시점 간 dedup 외부 기준선(`dd-sarif-sdk`). 매칭 알고리즘 내부(어떤 속성을 어떤 순서로 비교하는지)는 문서에 없다 🔶 → v0.2에 고정 픽스처로 동작을 관찰하고 소스를 읽어 기록 | ✅(라이선스, 기능) / 🔶(알고리즘) |
| 선행 연구 | Chen et al., "Utilizing Precise and Complete Code Context to Guide LLM in Automatic False Positive Mitigation" (arXiv 2411.03079 v2, 2025-05) | LLM4FPM. Juliet C/C++ 1.3 7개 CWE의 경보 7,194건, D2A, 실제 C/C++ 8개 프로젝트. Cppcheck·Infer·CSA, qwen2.5-32b, 5회 다수결. **TP 손실은 Table III 원시 수치로 계산할 수 있다**: TP 6,072 / FN 22, 즉 실제 버그의 약 0.36%를 기각. 실제 프로젝트는 표본 50건이고 실제 버그 기각은 평가하지 않았다. Juliet의 `bad`/`good` 이름 단서를 지웠다는 서술이 없다 | ✅ (본문) |
| 선행 연구 | Iranmanesh et al., "ZeroFalse: Improving Precision in Static Analysis with LLMs" (arXiv 2510.02534, 2025-10) | OWASP Benchmark Java(버전 미기재, CodeQL이 낸 1,974건) + 자체 OpenVuln(경보 58건). CodeQL만 사용, 10개 모델, temperature 0. **양성 클래스 해석이 본문 안에서 엇갈린다.** §4.1은 양성 = 실제 취약점으로 정의하지만, §4.2·§4.5·§5는 recall과 precision을 반대로 해석한다. 그래서 TP 손실로 인용할 수 없다. 단서 "중화"를 언급하지만 절차가 없다 | ✅ (본문) |
| 선행 연구 | Wagner et al., "Towards Effective Complementary Security Analysis using Large Language Models" (arXiv 2506.16899 v2, 2025-07) | OWASP Benchmark v1.2 + SpotBugs/FindSecBugs(2,015건, 결과 단위 무작위 80/20 분할). **"conservative analysis"(TPR 100%)를 1차 기준으로 둔다.** 예: GPT-4o는 test FP 128건 중 80건을 FN 0으로 걸렀다. 단, FN 0이 되는 임계값을 **test 분할에서 골랐고**, 분할이 템플릿 그룹 단위가 아니다 | ✅ (본문) |
| 선행 연구 | Du et al., "Reducing False Positives in Static Bug Detection with LLMs: An Empirical Study in Industry" (arXiv 2601.18844, 2026-01) | Tencent 비공개 데이터, 경보 433건(FP 328 / 실제 105). 4개 모델, LLM4PFA 등. 머리 수치는 FP 94~98% 제거이지만 **같은 설정의 실제 버그 recall은 0.75~0.88**이다. 즉 실제 버그의 12~25%를 버린다. 비공개 데이터라 재현 대상이 아니다 | ✅ (본문) |
| 선행 연구 | Kang, Aw, Lo, "Detecting False Alarms from Automatic Static Analysis Tools: How Far are We?" (arXiv 2202.05982, ICSE 2022) | FindBugs 경보, Java 9개 프로젝트, SVM 등(LLM 아님). **정답 레이블이 특징으로 누출되었고, train과 test가 중복된다**(test 15,695건이 중복 제거 후 2,615건). 이를 고치면 평균 F1이 0.88에서 0.38로 떨어진다 → 본 설계의 분할·누수 통제 근거(§5.6) | ✅ (본문) |
| 선행 연구 | Wen et al., "Automatically Inspecting Thousands of Static Bug Warnings with Large Language Model: How Far Are We?" (ACM TKDD 18(7), 2024, DOI 10.1145/3653718, 통칭 LLM4SA) | arXiv판은 찾지 못했다. 1저자 사이트의 출판사 PDF로 읽었다. Juliet C/C++(SARD 112) 6,904건 포함, 총 9,547건. Cppcheck·CSA·Infer, gpt-3.5-turbo-16k와 Llama-2-70b. "unknown"을 보수적으로 오답(실제 버그면 FN)으로 세고 recall을 보고한다. 표는 FP+FN을 합쳐 보고한다. 누출 위협은 "significant concern이 아니다"라고 판단했다 | 🔶 (PDF 텍스트를 직접 추출해서 읽었기 때문에 표 일부가 깨졌다. "없다"는 판단은 약하다) |

> 본문을 읽고 확인한 공통점(2026-11-29)은 세 가지다.
> 1. TP 손실을 따로 보고하거나 원시 수치로 계산할 수 있는 연구는 2411.03079, 2506.16899, 2601.18844, LLM4SA다. 머리 수치(FP 제거율)만 보면 손실이 가려진다(2601.18844).
> 2. Juliet이나 OWASP Benchmark를 쓴 연구 중 이름·주석 단서를 지운 절차를 적은 연구는 없었다.
> 3. 임계값이나 분할을 test에서 정하거나 결과 단위로 나눈 사례가 있다.
>
> 이 세 가지가 본 설계의 TPLR 동시 보고(§6.1), 단서 정제(§5.6), 그룹 분할, 사전 등록(§2.1)의 근거다. 수치는 **조건이 다른 참고값**으로만 인용하고, 본 벤치마크 결과와 직접 비교하지 않는다. 세부 표는 v0.1에서 `docs/related-work.md`에 정리한다. 기타 actionable warning ML 연구의 체계 조사는 v0.1 범위다 ⚠️.

## 4. 데이터셋, 대상과 라이선스

### 4.1 SAST 대상 코드와 정답 출처

| 데이터셋 | 저장소/출처 | 라이선스 | 확인 | 정답 형태 | 사용 계획 |
|---|---|---|---|---|---|
| OWASP Benchmark Java | `OWASP-Benchmark/BenchmarkJava` (pom `version` 1.2) | GPL-2.0 | ✅ | `expectedresults-1.2.csv`: 테스트명, 범주, 실제 취약 여부, CWE. **2,740건(true 1,415 / false 1,325), 11개 범주**(범주 크기 35~504) | **v0.1 1차 대상** |
| OWASP Benchmark Python | `OWASP-Benchmark/BenchmarkPython` | GPL-3.0 | ✅ | `expectedresults-0.1.csv`: **1,230건(true 452 / false 778), 14개 범주**(Java 범주 외에 codeinj, deserialization, redirect, xxe. 범주 크기 16~326) | v0.2 |
| OWASP BenchmarkUtils | `OWASP-Benchmark/BenchmarkUtils` | GPL-3.0 | ✅ | 채점기 참고. **코드 복사 금지**, 동작만 참고 | 지표 교차 검증 |
| Juliet C/C++ 1.3 | NIST SARD test suite **#112** (NSA Center for Assured Software, 2017-10-01) | 17 USC 105에 따라 미국 내 저작권 비대상, 해외 권리는 CC0 1.0 | ✅ | 64,099 케이스, 118 CWE. `bad`/`good` 변형 | v0.2~0.3 (CWE 부분집합) |
| Juliet Java 1.3 | NIST SARD test suite **#111** (NSA CAS, 2017-10-01) | 위와 같음 | ✅ | 28,881 케이스, 112 CWE | v0.3 (CWE 부분집합) |
| (사용 안 함) Juliet Java 1.3 with extra support | SARD #109 (Paul E. Black, 2017-11-02) | 페이지에 라이선스 문구 없음 | ✅ (문구 없음 확인) | 28,881 케이스 | **쓰지 않는다.** 라이선스 문구가 있는 #111을 쓴다. "extra support"의 내용은 페이지에 설명이 없다 |
| CVEfixes | `secureIT-project/CVEfixes` v1.0.8 (2024-07-30), Zenodo DOI 10.5281/zenodo.4476563 | 코드 MIT ✅, 데이터 CC BY 4.0 ✅(README 배지, Zenodo 데이터 레코드 10.5281/zenodo.13118970 v1.0.8의 `license: cc-by-4.0`. 코드 레코드 10.5281/zenodo.13138703은 `mit-license`). 수집된 원 저장소 코드는 각 저장소 라이선스 ⚖️ | ✅ | 수정 커밋의 변경 메서드·파일 | v0.4 실제 OSS 약한 정답(§5.3). **컷오프 이전 세트로만 쓴다**(§5.7) |
| Post-cutoff 세트 | GHSA `github-reviewed` 중 평가 모델 학습 컷오프 이후 공개되고 `references[].type = FIX`(OSV enum ✅) 커밋이 있는 권고 | GHSA CC-BY-4.0 + 각 저장소 라이선스 | ✅/⚠️ | CVEfixes와 같은 방식 | v0.5 오염 대조군(§5.7) |
| 신규 작성 테스트 케이스 | 본 프로젝트가 평가 직전에 새로 작성 | MIT | — | 작성자가 지정 | v0.5 소량(범주당 ~10) 오염 대조군. 평가 후 공개 |

세부 주의사항:

- ✅ OWASP Benchmark Java 소스에는 범주가 들어간 서블릿 경로(`@WebServlet(value = "/pathtraver-00/BenchmarkTest00001")`)가 있다. `src/main/webapp/` 아래에도 범주 이름의 디렉터리(`cmdi-00`, `crypto-00`, `hash-00` 등)와 `*-Index.html`이 있다. 모두 §5.6 정제 대상이다.
- 🔶 OWASP Benchmark의 생성 방식.
  - 확인된 것 ✅: 표본 파일 3개(`BenchmarkTest00001/00002/00100.java`)가 "소스(쿠키 등) → `param` → 전파(`bar`, 예: Map put/get) → 싱크" 구조를 보인다. 공식 설명은 "Each test case in Benchmark has a single intentional CWE"이다.
  - 확인되지 않은 것: README와 프로젝트 페이지(2026-11-29 확인)에 템플릿 생성기나 템플릿 목록에 대한 공개 설명이 없다. 그래서 "템플릿 생성"이라는 구조 자체는 🔶로 둔다.
  - **다음 확인(v0.1 데이터 조사)**: 2,740개 파일 전부에서 (소스 유형, 전파 패턴, 싱크 API)를 정적으로 추출한다. 군집이 뚜렷하지 않으면 범주×싱크 API 그룹으로 대체한다(§5.6).
- ✅ Juliet 단서 형식. SARD #111 zip(SHA-256 `d985f417…347e60`)과 #112 zip(`ada9d7e1…688f38eb`)을 2026-11-29에 내려받아 원본 파일로 확인했다.
  - **Java 머리 주석**: `src/testcases`의 `.java` 파일 46,064개 모두에 `TEMPLATE GENERATED TESTCASE FILE`, `Label Definition File:`, `Template File:`, `Flow Variant:`가 있다. 템플릿은 175종이다(예: `sources-sinks-01.tmpl.java`).
  - **정답이 주석에 들어 있다**: `@description` 블록에 `CWE: 89 SQL Injection`, `BadSource:`, `GoodSource:`, `BadSink`, `GoodSink`가 적혀 있다.
  - **Java 함수명과 주석**: 함수명은 `bad()`, `good()`, `goodG2B()`, `goodB2G()`이다. 주석이 든 파일 수는 `/* POTENTIAL FLAW` 38,482개, `/* FIX` 36,722개, `/* FLAW` 2,688개, `INCIDENTAL` 13,038개다.
  - **C/C++**: 같은 머리 주석이 있다. 함수명은 `<케이스명>_bad()`, `static void goodG2B()`이고, `#ifndef OMITBAD`, `#ifndef OMITGOOD`, `#ifdef INCLUDEMAIN`이 있다. `OMITBAD`는 Java 파일에는 없다(0개).
  - **빌드 파일**: Java 배포본에는 Ant `build.xml`이 최상위와 CWE 디렉터리마다 있다 ✅. C/C++ 테스트 케이스 디렉터리에도 빌드 관련 파일이 있지만 종류는 구분하지 않았다 🔶(v0.2에 확인).
- ⚖️ CVEfixes와 post-cutoff 세트의 코드는 원 프로젝트 라이선스(GPL 포함 가능)를 따른다. 본 저장소에는 코드 조각을 넣지 않고 (저장소, 커밋 SHA, 경로, 라인 범위)만 배포한다.

### 4.2 SCA 대상과 취약점 데이터

| 항목 | 출처 | 라이선스/약관 | 확인 | 용도 |
|---|---|---|---|---|
| GitHub Advisory Database | `github/advisory-database` | CC-BY-4.0, OSV 형식 | ✅ | 취약점 정의, 영향 범위, alias. **v0.3 1차 취약점 출처** |
| OSV.dev 집계 데이터 | `google/osv.dev`(코드 Apache-2.0) | 원천별 라이선스는 `google.github.io/osv.dev/data/`에 공시되어 있다 ✅. GitHub Advisory·PyPA·Go·OSS-Fuzz·PSF·Android·Red Hat은 CC-BY 4.0. RustSec은 CC0 1.0이지만 GHSA에서 가져온 내용은 CC-BY 4.0(`rustsec/advisory-db` LICENSE). Ubuntu·Alpine 변환은 **CC-BY-SA 4.0**. Chainguard/Wolfi는 **CC-BY-NC-ND 4.0**. Debian·NVD 변환은 라이선스 표시 없음 | ✅ | 생태계 확장 시. **CC-BY 4.0과 CC0만 쓴다.** CC-BY-SA, CC-BY-NC-ND, 표시 없는 원천은 쓰지 않는다 |
| CISA KEV | `cisagov/kev-data` | CC0 1.0 | ✅ | 우선순위 정답("실제 악용됨")의 대리 지표 |
| EPSS | FIRST / Empirical Security. 과거 점수 `empiricalsec/epss_scores` | 무료, 등록 불필요, 출처 표시 요청 ✅. `empiricalsec/epss_scores` 저장소에는 LICENSE 파일이 없음(GitHub API `license: null`) ✅ | ✅ | 우선순위 기준선과 입력 특징 |
| CVSS | 권고에 포함된 벡터 | — | — | 기준선 |
| SCA 대상 프로젝트 | 고정 커밋의 공개 OSS(lockfile 보유) | 각 저장소 라이선스 | ⚠️ (후보 선정 후 개별 확인) | dedup·버전 판정 FP 대상 |
| 의도적 취약 앱(스모크 테스트) | `juice-shop/juice-shop` (MIT), `OWASP/NodeGoat` (Apache-2.0), `digininja/DVWA` (GPL-3.0), `WebGoat/WebGoat` (**GPL-2.0-or-later**, `LICENSE.txt`의 SPDX 식별자. GitHub API는 NOASSERTION으로 표시) | 위 | ✅ | 파이프라인 스모크 테스트 |

SCA 대상 프로젝트 선정 원칙(v0.3에서 확정): (1) OSI 승인 라이선스, (2) lockfile로 의존성 버전이 확정됨, (3) GHSA `github-reviewed` 권고의 영향 범위에 드는 의존성이 있음, (4) 생태계(npm/PyPI/Maven)와 규모 층화. 목록과 커밋 SHA를 고정해 배포하고 코드는 배포하지 않는다.

> SCA **우선순위(T2)** 는 프로젝트 의존성에서 KEV 양성이 거의 나오지 않을 수 있다(KEV는 공개 CVE의 약 0.5% ✅). 그래서 T2-SCA의 대상 집합은 프로젝트 의존성이 아니라 **GHSA `github-reviewed` 중 CVE가 있는 권고 전체 또는 층화 표본**으로 둔다(§5.5).

### 4.3 분석 도구 (트리아지 입력 생성기)

도구는 결과 공개 가능성에 따라 두 층으로 나눈다.

- **공개 층(public tier)**: OSI 라이선스 도구 + 규칙이 도구에 내장되었거나 OSI 라이선스인 경우. 이 층의 결과(공개 프로파일 SARIF, §4.5-4)와 점수를 릴리스로 공개한다. **확증적 가설은 공개 층 결과로만 판정한다.**
- **로컬 층(local tier)**: 약관·규칙 라이선스가 배포나 자동화 사용을 제한하는 도구. 사용자가 직접 받은 바이너리·규칙으로 자기 환경에서만 실행한다. 결과와 점수는 공개하지 않는다(사용자가 각자 재현).

| 도구 | 저장소 | 라이선스/약관 | 확인 | 작성일 최신 | 층 | 용도 |
|---|---|---|---|---|---|---|
| SpotBugs | `spotbugs/spotbugs` | LGPL-2.1 | ✅ | 4.10.5 (2026-10-12) | 공개 | SAST(Java, 바이트코드 필요) |
| Find Security Bugs | `find-sec-bugs/find-sec-bugs` | LGPL-3.0 | ✅ | 1.14.0 (2025-06-17) | 공개 | SpotBugs 보안 플러그인(규칙 내장) |
| Bandit | `PyCQA/bandit` | Apache-2.0 | ✅ | 1.9.4 (2026-02-25) | 공개 | SAST(Python, 규칙 내장) |
| Cppcheck | `cppcheck-opensource/cppcheck`(`danmar/cppcheck`에서 이전) | GPL-3.0 | ✅ | 2.22.0 (2026-09-19) ✅ | 공개 후보 | Juliet C/C++(빌드 불필요). CWE별 검사 범위 ⚠️ → v0.2에 Juliet CWE 부분집합으로 실측(문서에 CWE별 목록이 없음) |
| Flawfinder | `david-a-wheeler/flawfinder` | GPL-2.0(PyPI `GPL-2.0+`) | ✅ | 2.0.20 (PyPI 2026-05-17) ✅ | 공개 후보 | Juliet C/C++(빌드 불필요, 패턴 기반). 검사 범위는 Cppcheck와 같이 v0.2 실측 |
| PMD | `pmd/pmd` | `LICENSE` 원문: InfoEther BSD 계열 라이선스(문서에 DARPA 지원 고지 조항 포함) + Apache-2.0 본문 병기 ✅. GitHub API는 NOASSERTION | ✅ | 7.30.0 (2026-11-27) ✅ | 공개 후보(고지 조항 준수) | 보안 규칙이 적다. v0.2에 Java 보안 규칙 수를 세고 도입 여부를 정함 |
| CodeQL CLI | `github/codeql-cli-binaries` | GitHub CodeQL Terms and Conditions(비 OSI, 사용자 단위 라이선스) | ✅ (약관 원문) | v2.27.6 (2026-11-24) | **로컬** | SAST. 아래 약관 해석 참조 |
| CodeQL 쿼리 | `github/codeql` | MIT | ✅ | — | 로컬(CLI에 종속) | 위 |
| Semgrep CE (엔진) | `semgrep/semgrep` | LGPL-2.1 | ✅ | v1.187.0 (2026-11-24) | — | 엔진 자체는 문제 없음. 규칙이 문제 |
| Semgrep 레지스트리 규칙 | `semgrep/semgrep-rules` | Semgrep Rules License v1.0: "only for your own internal business purposes", 배포·서비스 제공 금지 | ✅ (원문) | — | **v0.x에서 사용하지 않음** | 공개 연구 벤치마크가 "내부 업무 목적"에 해당하는지 불분명 ⚖️ |
| Opengrep | `opengrep/opengrep` | LGPL-2.1 | ✅ | v2.1.0 (2026-11-25) | — | 엔진 |
| Opengrep 규칙 | `opengrep/opengrep-rules` | LGPL-2.1 + **Commons Clause v1.0**(Licensor: Semgrep, Inc.). OSI 라이선스 아님. "Sell" 금지 | ✅ (LICENSE 원문) | — | **로컬** | 비영리 연구 공개가 "Sell"에 해당하지 않는다고 보이지만 ⚖️ 검토 전까지 로컬 |
| OSV-Scanner | `google/osv-scanner` | Apache-2.0 | ✅ | v2.7.1 (2026-11-09) | 공개 | SCA |
| Trivy (+trivy-db) | `aquasecurity/trivy`, `aquasecurity/trivy-db` | Apache-2.0 | ✅ | v0.76.2 (2026-11-05) | 공개 | SCA |
| Grype (+grype-db, Syft) | `anchore/grype`, `anchore/grype-db`, `anchore/syft` | Apache-2.0 | ✅ | Grype v0.122.1 (2026-11-18), Syft v1.57.2 (2026-11-16) | 공개 | SCA |
| OWASP Dependency-Check | `dependency-check/DependencyCheck` (구 `jeremylong/DependencyCheck`는 archived) | Apache-2.0 | ✅ | v13.0.0 (2026-08-03) | 공개 | SCA(CPE 기반 → 오탐 다양성) |
| pip-audit | `pypa/pip-audit` | Apache-2.0 | ✅ | v2.10.1 (2026-06-10) | 공개(탐색적) | SCA(PyPI). SARIF·오프라인 모드가 없어 확증 판정에서 뺀다(§9.1) |
| SARIF SDK | `microsoft/sarif-sdk` | MIT | ✅ | v5.8.0 (2026-10-14) | 공개 | SARIF 검증, 시점 간 매칭 외부 기준선 후보 |

**실제 도구 실행 (v0.2 구현, 2026-11-30)**

- 도구 정보는 `specs/tools/*.yaml`에 있다. `atb scan`은 이미지를 **digest로 고정**해 로컬 컨테이너 엔진(개발 기기는 Rancher Desktop의 moby, arm64)에서 실행한다. 원본 트리는 읽기 전용으로 마운트하고, 스캔은 `--network none`으로 돌린다. 이미지와 바이너리는 배포하지 않는다.
- **Semgrep CE 1.186.0**(엔진 LGPL-2.1)은 **본 프로젝트가 작성한 규칙**(`rules/semgrep/java-servlet-security.yaml`, MIT, 13개)으로만 실행한다. 레지스트리 규칙은 쓰지 않는다. 엔진과 규칙 모두 결과 공개에 제약이 없으므로 **공개 층**이다.
  - 규칙은 공개 CWE 설명과 Java API 지식만으로 작성했다. 작성자가 Benchmark를 알고 있다는 편향은 §4.5-7, §12에 따라 "자체 규칙" 한계로 적는다.
  - Semgrep CE taint 분석은 함수 안에서만 흐름을 따라간다.
  - BenchmarkJava 정제본 2,740개 파일 스캔은 약 44초다.
- **CodeQL CLI 2.27.6**은 **로컬 층**이다. 번들(linux-arm64, SHA-256 `b582b902…`, 릴리스 체크섬 파일과 일치)은 `atb tools fetch`가 받는다. 결과는 공개하지 않고, `export_public`도 로컬 층 SARIF에 대해서는 건너뛴다.
  - buildless Java 추출은 Maven에 클래스패스를 물어본다. 그래서 Maven 이미지(digest 고정)에서, `atb deps resolve`가 받고 잠금 파일(`specs/tools/benchmark-java-m2.lock.sha256`, jar·pom 733개의 SHA-256)과 대조한 의존성 사본을 로컬 저장소로 쓴다.
  - Maven이 없으면 javac 오류가 143,915줄이고 taint 결과가 0건이었다. Maven을 쓰면 오류가 104줄이고 taint 결과가 나온다.
  - 전체 `java-security-extended`(124개 쿼리)는 전체 의존성과 함께 약 1시간이 걸려 30분 상한을 넘었다. 그래서 Benchmark 범주 CWE에 해당하는 표준 쿼리 13개만 고른 `rules/codeql/java-benchmark-cwes.qls`를 쓴다. 다른 CWE의 결과는 정답에서 어차피 `incidental`이다.
  - 소요 시간: DB 생성 약 2.5~3분, 분석 약 30초. T1 구성적 세트(파일당 케이스 2개)는 첫 실행에서 645초가 걸렸다. 2차 새 clone 검증에서는 분석이 30분 상한을 넘었다. 같은 VM에 다른 작업이 있었고, Docker 데몬이 응답하지 않았다. 원인은 확정하지 못했다 ⚠️. 시간 초과 때 `docker run` 클라이언트만 끝나고 컨테이너가 남던 문제는 고쳤다(작업마다 고유 이름을 붙이고 `docker kill`).
  - 네트워크를 쓰는 단계는 `atb deps resolve`(Maven Central)와 `atb tools fetch`(GitHub 릴리스)뿐이다.
- **⚖️ CodeQL 실행의 근거**: 아래 약관 해석 1항대로, 정제·섭동한 **로컬 사본**을 스캔하는 것은 "Open Source Codebase" 조항만으로는 분명하지 않다. v0.2는 과제 요청에 따라 "학술 연구" 조항과 OSI 라이선스 코드베이스(GPL-2.0) 분석 조항에 기대 개발 기기에서 한 번 실행했다. 결과는 로컬 층으로만 두고, README에 수치를 싣지 않으며, CI에서 실행하지 않는다. 법률 검토 전까지 이 상태를 유지한다.
- SpotBugs + Find Security Bugs는 v0.2에서도 실행하지 않았다. 바이트코드 빌드가 필요하고, 이번 범위의 실도구는 Semgrep CE와 CodeQL로 정했다.
- **v0.3 (2026-12-02)**: SpotBugs 4.10.5 + FSB 1.14.0, Bandit 1.9.4, gosec 2.30.0, Trivy 0.77.0을 실제로 실행했다.
  - SpotBugs는 BenchmarkJava 정제본을 javac로 컴파일한 뒤 돌렸다. helpers가 쓰는 `service/pojo`는 따로 컴파일해 분석 대상에서 뺐다. 보안 범주만 보고한다.
  - 실제 SARIF에서 확인한 특이점은 셋이다. SpotBugs는 `uriBaseId`와 `file:/src/...`(슬래시 하나)를 쓴다. Bandit은 CWE를 태그 `external/cwe/cwe-N`으로 주지만 eval·exec를 CWE-78로 둔다. gosec 2.30은 taint 규칙 G702·G703을 낸다.

**CodeQL 약관 해석 (v0 문서의 오류 정정)**

약관 원문 ✅의 요지:
- 허용(어떤 코드든): 학술 연구, 시연, OSI 라이선스 쿼리의 회귀 테스트.
- 허용(Open Source Codebase, 즉 OSI 승인 라이선스로 공개된 코드베이스만): 분석. 그 코드베이스가 **GitHub.com에서 호스팅·유지되는 경우에만** 자동화된 분석·CI·CD 중 CodeQL DB 생성.
- 금지: 그 밖의 맥락에서 자동화된 분석·CI·CD 중 DB 생성, 비 OSS 코드베이스에 사용, 소프트웨어를 share/publish/distribute/lend하거나 호스팅 솔루션으로 제공.

본 설계에 적용하면:
1. 정제·섭동한 **로컬 사본**은 GitHub.com에 호스팅된 코드베이스가 아니다. Juliet은 OSI 라이선스가 아니다(퍼블릭 도메인/CC0). 따라서 이들을 `atb scan`으로 **자동 스캔하는 것은 "Open Source Codebase" 조항으로는 허용되지 않는다.** "학술 연구" 조항에 기댈 수 있는지는 ⚖️ 법률 검토가 필요하다.
2. 그래서 **CodeQL을 필수 도구에서 뺀다.** v0.1~v0.x의 확증 결과는 공개 층 도구로만 만든다.
3. CodeQL은 로컬 층 선택 어댑터로만 둔다. 사용자가 약관에 동의하고 직접 받은 CodeQL 바이너리를 지정하면 쓴다. CodeQL이 들어간 컨테이너 이미지는 만들지도 배포하지도 않는다. 공개 CI에서는 CodeQL을 실행하지 않는다.
4. 법률 검토 결과 학술 연구 조항으로 허용된다고 판단되면 v0.6 이후 공개 층 편입을 다시 검토한다.

**SARIF 필드 채움표 (소스 코드 기준)**

2026-11-29에 각 저장소 기본 브랜치에 있는 SARIF 출력 코드를 읽고 확인했다. 착수 시 고정 버전에서 실제 출력으로 다시 확인한다(v0.1 DoD).

| 도구 | SARIF 출력 코드 | `fingerprints` | `partialFingerprints` | `codeFlows` | `rank` | 코드 조각 | CWE 표현 |
|---|---|---|---|---|---|---|---|
| SpotBugs | `sarif/SarifBugReporter.java`, `Result.java` | 없음 | 없음 | 없음 | 없음 | 없음 | 규칙 `relationships` + `taxa`(CWE 분류 체계) |
| Bandit | `bandit/formatters/sarif.py` | 없음 | 없음 | 없음 | 없음 | **`region.snippet`, `contextRegion.snippet` 있음** | 규칙 속성. 결과 속성에 `issue_confidence`, `issue_severity` |
| OSV-Scanner | `internal/output/sarif.go` | 있음(취약점 ID + lockfile 경로 + 패키지) | `primaryLocationLineHash` | 없음 | 없음 | 없음 | — |
| Trivy | `pkg/report/sarif.go` | 없음 | 없음 | 없음 | 없음 | 없음 | 규칙 속성(CVSS 등). `level`은 심각도에서 변환 |
| Grype | `grype/presenter/sarif/presenter.go` | 없음 | `primaryLocationLineHash` = sha256(유형, 이름, 버전, 경로) + `":1"`(라인 정보 없음) | 없음 | 없음 | 없음 | — |
| Dependency-Check | `templates/sarifReport.vsl` | 없음 | `vulnerabilityHash` = MD5(취약점 이름) | 없음 | 없음 | 없음 | — (`level`은 항상 `"warning"`) |
| pip-audit | **SARIF 출력 없음**. 형식은 columns, json, cyclonedx-json, cyclonedx-xml, markdown(README) | — | — | — | — | — | JSON을 내부 모델로 바로 변환 |

**실제 출력으로 확인한 행 (v0.2 구현, 2026-11-30, BenchmarkJava 정제본)**

| 도구 | `fingerprints` | `partialFingerprints` | `codeFlows` | `level` | 코드 조각 | CWE 표현 | 규칙 위치 |
|---|---|---|---|---|---|---|---|
| Semgrep CE 1.186.0 | **모든 결과에 `{"matchBasedId/v1": "requires login"}`**(로그인하지 않은 실행의 자리표시값. 정규화가 지운다) | 없음 | 없음 | 없음(규칙 기본값) | `region.snippet` 있음(1,964건 전부) | 규칙 `properties.tags`의 `"CWE-78: …"` | driver |
| CodeQL 2.27.6 | 없음 | `primaryLocationLineHash` 모든 결과. **줄 내용만 해시하고 경로를 넣지 않는다**(dd-fp는 (도구, 규칙, URI)로 범위를 좁힌다) | path-problem 결과 2,934 / 3,449 | 없음(규칙 `defaultConfiguration`) | 없음 | 규칙 `properties.tags`의 `external/cwe/cwe-089` | driver(extensions는 규칙 0개) |

여기서 나오는 설계 결론은 세 가지다.
- **공개 층 SAST 도구(SpotBugs, Bandit)는 지문을 채우지 않는다.** 그래서 H1a(시점 간 매칭)는 본 프로젝트가 Appendix B 권고대로 계산한 지문과 SARIF SDK `match-results-forward`로 검증한다. 이 사실을 사전 등록 문서에 적는다.
- SCA 도구의 지문은 도구마다 키와 구성 요소가 다르다. 그래서 지문 비교는 같은 도구 안에서만 한다(§12).
- Bandit은 코드 조각을 출력한다. 따라서 공개 프로파일 변환(§4.5-4)이 필수다.
- SpotBugs/FindSecBugs는 바이트코드가 필요하다. OWASP Benchmark Java는 Maven 프로젝트(pom.xml ✅)이므로 한 번 빌드해 고정한다. 정제본도 빌드해야 하므로 정제는 컴파일 가능성을 유지해야 한다(§5.6).
- 도구 버전은 착수 시점에 고정하고(§9), 위 "작성일 최신"은 참고 값이다.

### 4.4 정답 출처 요약

```
SAST TP/FP     : OWASP Benchmark CSV, Juliet bad/good           (강한 정답, 합성 코드)
                 CVEfixes / post-cutoff 수정 커밋 대응           (약한 정답, 실제 코드, §5.3)
                 사람 검토 표본                                  (중간 정답)
SAST dedup (a) : 구성적 다중 취약 세트 + 사람 주석 쌍 표본       (기준선과 독립, §5.2a)
SAST dedup (b) : 구성적 섭동 기록                                (구성에 의한 정답, §5.2b)
SCA  dedup (c) : OSV aliases 대칭화·폐포 + (purl, version)       (오라클. 방법은 이 정보를 받지 않음)
SCA  FP        : OSV ranges/versions 재평가 + DB 시점 정렬       (오라클, 버전 판정 오탐만)
우선순위       : SAST=TP 여부·CWE 등급, SCA=전향적 KEV 등재
```

### 4.5 라이선스 준수 정책

1. **대상 코드는 재배포하지 않는다.** `fetch` 단계가 고정 커밋 SHA와 파일별 SHA-256으로 사용자 환경에 내려받는다.
2. **정답 파일의 배포 범위를 출처별로 나눈다.**
   - OWASP Benchmark 정답 CSV: GPL 저작물의 일부다. 복사하지 않고 고정 커밋에서 내려받아 읽는다 ⚖️.
   - 본 프로젝트가 만드는 정답(dedup 클러스터, 대응 레이블, 사람 레이블): 코드 본문 없이 (출처, 커밋, 경로, 라인, 규칙 ID, 레이블)만 담는다. 이것이 GPL 저작물의 파생물인지는 ⚖️. v0.1은 로컬 생성 기본, 공개 여부는 v0.2에 결정한다.
   - CVEfixes(CC BY 4.0) 유래 레이블을 배포하면 CC BY 4.0 출처 표시를 한다(NOTICE에 저작자, 데이터셋 이름, DOI, 라이선스 링크, 변경 사실) ✅.
   - GHSA(CC-BY-4.0) 유래 데이터도 같은 방식으로 출처를 표시한다 ✅. KEV(CC0)는 제약 없음 ✅.
3. **EPSS**: FIRST는 무료 사용과 출판·제품 사용 시 출처 표시를 요청한다 ✅. 다만 과거 점수 저장소에는 LICENSE 파일이 없다 ✅. 그래서 EPSS 원본 파일은 저장소에 포함하지 않고 날짜를 지정해 내려받는다. 결과 보고서에는 "EPSS (FIRST, 점수 생성 Empirical Security), 모델 버전, 점수 날짜"를 표시한다.
4. **SARIF 공개 프로파일**: SARIF에는 원본 코드 텍스트가 들어갈 수 있다(`region.snippet` §3.30.13, `physicalLocation.contextRegion` §3.29.5 ✅, 그리고 `message`나 `codeFlows` 위치 메시지에 인용된 코드). 공개 층 결과를 배포할 때는 **공개 프로파일**로 변환한다.
   - 지울 것: 모든 `snippet`, `contextRegion`, `artifact.contents`, 코드 인용이 섞일 수 있는 메시지 텍스트(규칙 ID와 메시지 템플릿 ID만 남김), `codeFlows`의 위치 메시지.
   - 남길 것: 도구·규칙 메타데이터, URI(상대 경로), region의 라인·열 번호, 지문, 공개 가능한 속성.
   - 변환 규칙은 `specs/sarif/public-profile.yaml`로 고정하고, 공개 전에 원본 코드 n-gram이 남아 있는지 검사한다.
   - **(v0.1 구현, I-04)** 지우는 필드 목록은 명세의 `*_fields_removed`에 있고 테스트가 필수 항목을 고정한다. 위 목록에 더해 `toolExecutionNotifications`/`toolConfigurationNotifications`, `threadFlowLocation.state`, `result.properties`/`run.properties`, `webRequest`/`webResponse`, `graphs`, `versionControlProvenance` 등을 지운다. 절대 URI(`file:` 등 스킴, `/`나 드라이브 문자로 시작)는 `originalUriBaseIds` 기준 상대 경로로 바꾸고, 기준이 없으면 export를 실패시킨다. 마지막에 출력 전체에서 절대 경로 모양의 문자열을 찾아 있으면 실패시킨다. 잔존 검사의 원본은 테스트 케이스만이 아니라 **데이터셋의 모든 `.java` 파일**(helpers 포함)이다. 실제 SpotBugs/FSB 출력에 이 필드들이 있는지는 아직 확인하지 못했다 ⚠️.
   - 원본 SARIF는 로컬 전용이다.
5. **로컬 층 도구**(CodeQL, Opengrep 규칙): 결과, SARIF, 점수를 공개하지 않는다. 어댑터와 실행 절차만 배포한다. Semgrep 레지스트리 규칙은 v0.x에서 쓰지 않는다.
   - **(v0.2 구현, V-02) 실행 단위 전파**:
     - 입력 SARIF 중 하나라도 로컬 층이면(실험 파일의 `tier: local` 또는 그 SARIF의 `.scan.json`) **실행 전체가 로컬 층**이다. T3 `atb run`과 T1 `atb t1 run` 모두 같다.
     - 결과 폴더의 `publishable.json`은 `manifest.json`만 공개 가능으로 두고, 나머지는 이유와 함께 `local_only`로 적는다. 보고서 첫머리에는 LOCAL TIER 경고가 붙는다.
     - "결과"의 범위: 지표, 점수, 판정, SARIF는 공개하지 않는다. 결과 건수, 규칙별 건수, 소요 시간, 오류 줄 수 같은 재현용 운영 정보는 DESIGN·README에 적는다(예: CodeQL 3,449건, path-problem 2,934건, javac 오류 104줄). 지문 충돌 106 클러스터 같은 **방법 동작의 관찰**은 도구 SARIF의 형식 특성(§4.3 표)으로 적는다.
6. **LGPL/GPL 도구**(SpotBugs, FindSecBugs, Cppcheck, Flawfinder, Semgrep/Opengrep 엔진): 수정 없이 별도 프로세스로 실행하고, 링크하지 않는다. **도구가 든 컨테이너 이미지를 배포하지 않는다.** Dockerfile만 배포한다. 배포 정책을 바꾸게 되면 LGPL/GPL 고지와 소스 제공 의무를 따르는 절차를 먼저 만든다. (v0.2 구현: Semgrep CE는 공식 이미지를 digest로 pull해 수정 없이 실행한다. 이미지는 배포하지 않는다.)
7. **자체 작성 규칙(선택)**: Opengrep용 자체 규칙(MIT)을 쓰게 되면 공개 CWE 설명과 공개 문서만 보고 작성한다. 작성 시점 해시를 기록하고, 결과는 "자체 규칙" 층으로 분리 보고한다. 작성자가 이미 Benchmark를 알고 있다는 편향을 한계로 명시한다(§12).
8. **LLM 출력**: 대표 제공자 3곳의 약관에서 출력 소유 조항을 원문으로 확인했다 ✅(2026-11-29).
   - Anthropic Commercial Terms(2025-06-17 시행) §B: "Customer ... owns its Outputs".
   - OpenAI Services Agreement(2026-01-01 시행) §4.1: "Customer ... owns all Output". 이 계약에 편입된 Sharing & Publication Policy는 공개할 때 AI의 역할을 분명히 밝히라고 요구한다.
   - Gemini API Additional Terms(2026-03-23 시행): "Google won't claim ownership over that content". 공개 전 신중한 판단을 요구한다.
   - 따라서 응답 캐시를 공개할 때는 다음을 지킨다.
     - 모델 출력임을 파일 머리와 README에 표시한다.
     - Google 검색 그라운딩은 쓰지 않는다(그라운딩 결과에는 별도 제한이 있다).
     - 공개 시점에 약관을 다시 확인하고 조회일을 기록한다.
   - 응답에 대상 코드(GPL 등)가 인용되었을 수 있으므로, 공개 전에 코드 인용 여부를 검사한다.
9. `NOTICE`에 위 내용을 모은다(v0.1 구현: `NOTICE` 작성. 저장소에 커밋한 서드파티 데이터와 벤더링한 코드가 없으므로 `third_party/LICENSES/`는 만들지 않았다. 의존 패키지는 uv가 PyPI에서 설치하며, 버전과 메타데이터상 라이선스를 `NOTICE`에 적었다).

## 5. 정답/평가 데이터 구성

### 5.1 공통 내부 모델 (Finding)

모든 도구 결과는 SARIF 2.1.0 `result`(§3.27)를 기준으로 한 내부 모델로 바꾼다.

```
Finding = {
  finding_id,                 # 본 프로젝트가 부여(실행 ID + 순번), 내용 해시 포함
  tool, tool_version, run_id, tier: public|local,
  rule_id, rule_name,         # result.ruleId(§3.27.5), reportingDescriptor(§3.49)
  cwe[],                      # 규칙 메타데이터(tags/relationships)에서 추출 → CWE 정규화(§5.4)
  kind, level, rank,          # §3.27.9, §3.27.10, §3.27.25 (아래 기본값 규칙)
  primary_location: {uri, start_line, end_line, start_col, snippet_hash},  # §3.29, §3.30
  logical_location,           # §3.33 (함수/메서드 이름)
  code_flow?,                 # §3.27.18 (있으면)
  fingerprints?, partial_fingerprints?,   # §3.27.16, §3.27.17
  # SCA 전용
  package: {purl, ecosystem, name, version}, vuln_ids_reported[], aliases_reported[], fixed_versions[]
}
```

- **level과 rank의 기본값**: SARIF 원문 절차를 그대로 구현한다 ✅. `level`은 §3.27.10의 절차(결과 → 규칙 구성 `defaultConfiguration` → 기본값)를 따른다. `rank`는 `kind`가 `fail`일 때만 의미가 있고, 없으면 `level`과 같은 절차로 정한다("warning" 자리에 -1.0). 그래도 값이 없을 때만 -1.0(알 수 없음)이다. `kind`가 `fail`이 아니면 rank는 없어야 한다.
- SARIF 원본은 로컬에 그대로 보관한다(공개하지 않음, §4.5-4). 변환은 결정론적이다. 변환 손실(원본에 있는데 내부 모델에 없는 필드)을 따로 집계한다.
- **(v0.1 구현)** `src/appsec_triage_bench/model.py`, JSON 스키마 `schemas/finding.schema.json`. SAST 필드만 구현했고 SCA 필드(`package` 등)는 v0.3에 넣는다. `finding_id`는 `F<순번 6자리>-<내용 해시 12자리>`이고, 내용 해시는 (도구, 규칙 ID, URI, 시작 라인, 시작 열, 메시지)로 만든다. `level_source`(result / kind-not-fail / override / rule-default / sarif-default)를 함께 기록한다. 규칙 해석은 driver 규칙만 한다. extension 규칙(`toolComponent` 참조)은 v0.1 범위 밖이다.
- **§3.27.10 의사 코드 해석 (v0.1 구현)**: 원문 의사 코드는 `ELSE`(규칙 `defaultConfiguration` 사용)를 "`result.provenance.invocationIndex` ≥ 0" 검사에 붙여 놓았다 ✅(2026-11-29 원문 HTML 확인). 글자 그대로 읽으면 invocation을 가리키지만 override가 없는 결과는 규칙 기본값을 건너뛰고 `"warning"`이 된다. 의사 코드 안의 주석("There is no configuration override for level. Is there a default configuration for it?")이 밝힌 의도대로 **override → defaultConfiguration → "warning"(rank는 -1.0)** 순서로 구현했다. 테스트(`tests/test_sarif.py`)에 두 경우를 모두 넣었다.
- 트리아지 방법에 주는 입력은 **Finding + 허용된 문맥(정제된 코드 창, 파일, 저장소 접근 범위)**이다. 정답, 테스트명, 정답 파일 경로, SCA 오라클 스냅샷은 주지 않는다(§5.6).

### 5.2 T1 중복 제거 정답

**(a) SAST 도구 간 중복 — 기준선과 독립인 정답**

v0 설계는 "같은 테스트 케이스 + 같은 범주"를 정답으로 썼다. 그런데 OWASP Benchmark는 테스트 케이스마다 소스 파일이 하나뿐이어서(`testcode/BenchmarkTest#####.java`), 이 정답은 `dd-loc-cwe` 기준선과 사실상 같은 규칙이었다(순환). 그래서 정답을 다음 두 가지로 바꾼다.

1. **구성적 다중 취약 세트(composite set)**: 서로 다른 테스트 케이스 둘 이상의 취약 로직을 **한 파일 안의 별도 메서드**로 합친 합성 파일을 만든다. 같은 CWE의 서로 다른 취약점을 같은 파일, 가까운 라인에 두는 경우와 다른 CWE를 두는 경우를 모두 만든다. 정답 클러스터 = (원래 테스트 케이스 ID, 범주). 원래 테스트 케이스 ID는 합성 기록에만 남고 코드에는 없다. 이 세트에서는 "같은 파일 + 같은 CWE"가 정답이 아니므로 위치·CWE 휴리스틱도 틀릴 수 있다.
   - 합성 후 컴파일되는지, 원래 테스트 케이스의 정답이 유지되는지(합성 전후 같은 도구가 같은 메서드에서 같은 결과를 내는지)를 검사하고, 바뀐 것은 뺀다.
2. **사람 주석 쌍 표본**: 실제 OSS(v0.4) 결과에서 도구 간 후보 쌍을 층화 추출한다(같은 파일·다른 파일, 라인 거리 구간, CWE 일치·불일치). 2인이 독립적으로 "같은 문제/다른 문제"를 레이블한다.
- 원래 Benchmark에서의 도구 간 dedup은 **"정답과 기준선 규칙이 같은 위생 검사(sanity check)"**로만 보고한다. RQ1(a) 판정에는 쓰지 않는다.
- 같은 도구가 한 문제를 여러 위치(source, sink)로 나눠 보고하면 같은 클러스터로 본다. 판정 기준은 `docs/annotation-guide.md`에 적는다.

**(b) SAST 시점 간 중복 (결과 추적)**

- 고정 코드에 **구성적 섭동**을 적용해 "개정본"을 만들고 두 버전을 스캔한다. 섭동 기록으로 정답 대응이 자동으로 정해진다.
- **정답 상태는 {new, unchanged, absent} 세 가지**로 한다. SARIF의 `updated`는 "도구가 중요하다고 보는 방식으로 바뀐 결과"로 정의되어 있어 ✅, 도구와 무관한 정답을 만들 수 없다. 그래서 1차 채점에서는 `updated`와 `unchanged`를 같은 상태("matched")로 합친다. 보조 지표로만, `updated`를 "같은 문제이고 메시지나 위치(라인 외)가 바뀜"으로 운영적으로 정의해 따로 보고한다.
- **섭동 종류별 기대 동작**을 Appendix B 권고(지문에 도구 이름·규칙 ID·파일 경로를 쓰고 절대 라인 번호는 쓰지 않음 ✅)에 맞춰 명세로 고정한다.

| 섭동 | 정답 상태 | Appendix B 기준 기대 지문 동작 | Fingerprint Stability 채점 |
|---|---|---|---|
| 위에 줄 삽입(라인 이동) | matched | 유지되어야 함 | 포함 |
| 파일 내 함수 순서 변경 | matched | 유지되어야 함 | 포함 |
| 포맷 변경, 무관한 코드 추가 | matched | 유지되어야 함 | 포함 |
| 지역 변수 이름 변경 | matched | 도구 구현에 따라 다름 | 포함(보조로 분리 표시) |
| 파일 이동·이름 변경 | matched | **바뀌는 것이 표준대로의 동작**(경로를 쓰므로) | **제외.** 대신 경로 변경을 추적하는 방법의 Tracking Accuracy로만 평가 |
| 진짜 수정(fix) | absent | 사라져야 함 | 해당 없음(탐지율로 평가) |
| 새 취약점 삽입 | new | 새 지문 | 해당 없음 |

- 실제 커밋 이력(CVEfixes 대상 저장소의 연속 커밋)은 v0.4에서 보조로 쓰고, 정답은 사람이 표본 레이블한다.

**(c) SCA 식별자 간 중복**

- 정답 키 = (정규화 purl, 해석된 버전, 정규 취약점 클러스터).
- 정규 취약점 클러스터: 고정 시점 GHSA 스냅샷에서 다음 순서로 계산한다.
  1. `withdrawn`이 있는 권고는 클러스터 계산에서 빼고 목록으로 보고한다.
  2. alias 관계를 **대칭화**한다. OSV는 대칭·전이를 "should be considered"로 권고할 뿐이라서 ✅ 실제 데이터에는 비대칭 alias가 있을 수 있다. 대칭화 전의 비대칭 비율을 보고한다.
  3. 전이 폐포를 계산한다. `upstream`과 `related`는 합치지 않는다.
  4. 한 CVE에 GHSA가 여럿인 경우 등 이상 사례를 목록으로 보고한다.
- **트리아지 방법은 오라클 스냅샷을 받지 않는다.** 도구가 출력에 담은 ID, alias, 패키지 표기만 쓴다. 따라서 이 과제는 "도구 출력의 ID·패키지 표기 차이를 방법이 얼마나 정규화하는가"를 측정한다.
- 오라클 자체(`oracle-osv-alias`)는 정의상 F1 = 1.0이므로 **상한(ceiling)**으로만 표시하고 기준선 비교에서 뺀다.

### 5.3 T3 오탐 판정 정답

| 출처 | 결과 → 정답 매칭 규칙 | 정답 강도 |
|---|---|---|
| OWASP Benchmark | 결과 위치 파일 = 테스트 케이스 파일이고, 결과 CWE(정규화)가 CSV 범주의 CWE와 같으면 CSV의 `real vulnerability` 값을 레이블로 쓴다. CWE가 다르면 `incidental`(기본 채점에서 빼고 따로 보고) | 강함. 단 **CSV에는 라인 정보가 없어서**, 정답 케이스 안의 엉뚱한 라인(취약하지 않은 싱크)을 지적한 결과도 TP가 된다. 표본 검토로 "위치 오류 TP" 비율을 추정해 보고한다 |
| Juliet | 결과 위치가 `bad` 변형 함수 안이고 CWE가 테스트 케이스 CWE와 같으면 TP, `good*` 변형 안이면 FP. 그 밖은 `incidental` | 강함. 함수 구조(`bad`, `good`, `goodG2B`, `goodB2G`)와 머리 주석의 CWE는 원본 파일로 확인했다 ✅(§4.1). 정제 뒤에는 정제 전에 남긴 매핑 기록으로 판정한다 |
| CVEfixes / post-cutoff | 취약 커밋(수정 직전)을 스캔한다. 결과가 수정 커밋이 바꾼 메서드 안에 있고, CWE가 CVE의 CWE와 같거나 같은 범주이고, 수정 커밋 스캔에서 그 결과가 사라지면 **probable-TP**. 수정이 바꾸지 않은 코드의 결과는 **unknown**(채점 제외) | 약함 |
| 사람 검토 | probable-TP와 unknown 중 층화 표본을 2인이 독립 레이블(TP/FP/불확실) | 중간 |
| SCA 버전 판정 | 도구가 보고한 (패키지, 버전, 취약점)에 대해 고정 GHSA 스냅샷의 `affected[].ranges`(type `SEMVER`/`ECOSYSTEM`/`GIT` ✅)와 `versions`로 영향 여부를 다시 계산한다. 영향 밖이면 FP. 단, 도구 DB 스냅샷 시점과 GHSA 스냅샷 시점이 다르면 해당 결과에 **`data-skew`** 레이블을 붙이고 기본 채점에서 뺀다(§9.1) | 결정론적 오라클(스냅샷 기준) |

- 약한 정답의 오류율은 사람 검토 표본으로 추정해 함께 보고한다.
- 주석자 간 일치도(IAA): Cohen's κ와 단순 일치율. 목표 κ ≥ 0.7(v0.4 실측 후 조정). 불일치는 조정 기록과 함께 해소한다.

### 5.4 CWE 정규화

- 고정 CWE 버전의 계층(ChildOf)으로 **"같은 범주"**를 정의한다. 한쪽이 다른 쪽의 조상/자손이고 거리 ≤ 2이면 같은 범주다.
- **데이터셋별로 범주 대응표를 따로 둔다**: `specs/cwe/benchmark-java.yaml`(11개 범주), `specs/cwe/benchmark-python.yaml`(14개 범주 ✅), `specs/cwe/juliet.yaml`.
- 고정 후보는 **CWE 4.21(Schema 7.x)과 CWE 5.0(Schema 8.0)**이다. 둘 다 2026-10-28 발표 ✅. v0.1에서 파서 호환성을 보고 정한다.
- **(v0.1 구현) v0.1은 CWE 4.21로 고정한다.** `cwec_v4.21.xml.zip`(SHA-256 `5225e2b4…718862`, XML `3bd5b7f8…6bdeb`, 스키마 `cwe_schema_v7.4.xsd`)을 내려받아 확인했다. `Weakness` 984개가 있고, `Related_Weakness Nature="ChildOf" View_ID="1000"`을 `CweGraph.from_xml`이 읽는다. CWE 5.0(Schema 8.0)은 내려받거나 파싱해 보지 않았다 ⚠️. 5.0으로 바꿀 때 파서와 정규화 회귀 테스트를 다시 돈다. 기본 매칭은 `exact`(범주 CWE와 같은 값만)이다. `same-category`(ChildOf 거리 ≤ 2)는 구현했지만 Benchmark 기본 채점에서는 쓰지 않는다. 이 선택은 정답 레이블을 바꾸므로 명세(`specs/cwe/benchmark-java.yaml`)에 고정한다. 버전을 바꿀 때는 정규화 회귀 테스트(대응표의 모든 쌍에 대해 같은 범주 판정이 유지되는지)를 돌리고 차이를 보고한다.

### 5.5 T2 우선순위 정답

- **SAST**: 관련도 rel(f) = 0(FP), 1(TP, 낮은 등급 CWE), 2(TP, 높은 등급 CWE). CWE 등급은 공개 목록(예: CWE Top 25 등재 여부) 기반으로 명세에 고정한다 ⚠️(사용할 목록과 버전 미정).
- **SCA — 전향적 시점 분할**
  - 대상 집합: GHSA `github-reviewed` 중 CVE가 있는 권고(전체 또는 층화 표본, §4.2).
  - 기준 시점 T: **평가하는 모든 LLM 중 가장 늦은 학습 컷오프보다 뒤**로 둔다. 모델별 공시 컷오프를 기록한다. 공시가 없으면 모델 공개일을 컷오프의 상한으로 본다. 이렇게 해야 LLM이 학습으로 알게 된 T 이후의 악용 사실을 쓸 수 없다.
  - rel(f) = 1 if T 이후 관측 창 W(기본 6개월, 사전 등록에서 확정) 안에 KEV에 새로 등재됨, else 0. T 이전에 이미 KEV에 있던 취약점은 대상에서 뺀다.
  - 입력 특징(CVSS, EPSS, 권고 메타데이터)은 T 시점 스냅샷만 쓴다. EPSS는 과거 일자 점수를 받을 수 있다 ✅(2021-04-14부터).
  - **EPSS 모델 버전 경계**: EPSS는 모델 버전이 바뀌는 날 점수가 불연속으로 바뀐다 ✅. T와 관측 창은 한 모델 버전(작성일 기준 v5, 2026-06-15 시작) 안에 두고, 모델 버전을 결과에 기록한다.
  - **기대 양성 수 사전 추정**: 공개 CVE 중 KEV는 약 0.5%다 ✅. 연간 KEV 신규 등재 수는 CISA 공식 JSON 피드(catalogVersion 2026.11.27, 총 1,808건)의 `dateAdded`로 셌다 ✅. 2022년 555건, 2023년 187건, 2024년 186건, 2025년 245건, 2026년(11-27까지) 324건이다. 2021년 311건은 카탈로그를 처음 만들 때 한꺼번에 넣은 것이 포함되어 있어 추정에서 뺀다. 따라서 W = 6개월이면 KEV 신규 등재는 약 90~160건으로 본다. 그중 GHSA reviewed 권고(오픈 소스 패키지)와 겹치는 비율은 아직 모른다 ⚠️. v0.5 착수 시 GHSA 스냅샷과 CVE로 조인해 실측하고, 그 값으로 W 안의 기대 양성 수를 계산한다. §6.5의 최소 양성 수(기본 30)에 못 미치면 W를 늘리거나 H5를 판정 보류로 둔다.
- KEV는 "악용 확인" 목록이라 누락이 많다(관측 편향). "KEV 재현율 대리 지표"로만 해석한다(§12).

### 5.6 누출 통제와 데이터 분할

**단서 정제(sanitization)**

- 트리아지 방법에 코드를 보여 줄 때 정답을 드러내는 단서를 지운 **정제 뷰**를 쓴다.
- 정제 대상(최소 목록):
  - OWASP Benchmark: 테스트명(`BenchmarkTest#####`, CSV 키), **서블릿 경로의 범주 문자열**(`@WebServlet(value = "/pathtraver-00/...")` ✅), **`src/main/webapp/` 아래 범주 이름 디렉터리와 HTML 파일 이름**(`cmdi-00/`, `crypto-Index.html` 등 ✅), 패키지 경로의 `testcode`.
  - Juliet ✅(§4.1에서 원본 확인):
    - 머리 주석 전체: `TEMPLATE GENERATED TESTCASE FILE`, `Label Definition File:`, `Template File:`, `@description`의 `CWE:`·`BadSource:`·`GoodSource:`·`BadSink`·`GoodSink`, `Flow Variant:`
    - 함수명: `bad`, `good`, `goodG2B`, `goodB2G`, C의 `<케이스명>_bad`
    - 주석: `FLAW`, `POTENTIAL FLAW`, `FIX`, `INCIDENTAL`
    - C/C++ 매크로: `OMITBAD`, `OMITGOOD`, `INCLUDEMAIN`
    - 파일·디렉터리·패키지 이름에 든 CWE 번호, 이름, 변형 번호
  - CVEfixes / post-cutoff: 커밋 메시지, CVE/GHSA ID, 브랜치·태그 이름, 이슈 링크.
- **단서 후보 자동 탐지**: 정제 후 코드에서 범주 문자열, CWE 번호, `vuln`/`safe`/`good`/`bad`/`true`/`false` 같은 어휘, 정답 CSV의 키를 grep한다. 0건이 될 때까지 규칙을 보강한다(v0.1 DoD).
- **라인 보존**: 정제는 라인 수를 바꾸지 않는다(토큰은 같은 줄에서 바꾸고, 주석은 같은 줄 수의 빈 주석으로 바꾼다). 그래서 정제본에서 나온 결과 위치를 원본 위치로 그대로 대응시킬 수 있다.
- **정제 전후 일치 검사**: 정제본도 컴파일되어야 하고, 같은 도구가 정제 전후에 같은 (파일 대응, 라인, 규칙) 결과를 내는지 검사한다. 서블릿 경로 변경처럼 도구 결과를 바꿀 수 있는 정제는 특히 확인한다. 결과가 바뀐 테스트 케이스는 빼고 목록을 공개한다.
- 스캔은 정제본에 대해 한다.
- **(v0.1 구현)** `sanitize/java.py`, 명세 `specs/sanitize/benchmark-java.yaml`.
  - 주석은 "같은 줄 수의 빈 주석"이 아니라 **문자를 공백으로 바꾼다**(줄바꿈 유지). **라인은 항상 보존된다. 열은 주석과 테스트명에서만 보존된다**(I-10). 테스트명은 같은 길이의 ID로 바꾸지만, 서블릿 경로(`/pathtraver-00/` → `/t/`), 패키지(`testcode` → `cases`), 진단 단어 치환은 같은 줄의 열을 옮긴다. 그래서 정제본 스캔의 `startColumn`은 원본 열이 아니다. 정답 매칭은 파일과 라인만 쓴다.
  - 테스트명은 `Case` + 숫자 불투명 ID로 바꾼다(파일 이름 포함). ID는 **원래 이름과 같은 길이**(최소 8자리)이고 숫자만 쓴다(16진수는 `bad` 같은 단어를 만들 수 있다). 테스트명 패턴이나 접두어가 불투명 ID와 겹치면 실행을 거부한다.
  - **(v0.1 구현, I-06) 솔트는 비밀이다.** 공개 명세에 솔트를 두면 정제 ID → 테스트명 → 공개 CSV 정답을 누구나 복원할 수 있다. 솔트는 설치마다 `<data_dir>/secrets/sanitize-salt`(무작위 32바이트, 권한 0600, git 제외) 또는 환경 변수 `ATB_SANITIZE_SALT`에서 오고, 명세에 `salt`가 있으면 거부한다. manifest에는 솔트의 SHA-256만 남긴다. 별칭(ID → 테스트명)은 채점 쪽에만 있다(`atb sanitize`는 정제본 폴더 밖 `<out>.alias.json`에 쓴다). 결과가 솔트에 의존하지 않도록, 분할·특징·보고에 쓰는 정제본은 ID를 고정 토큰(`CaseID`)으로 가린다. 서로 다른 솔트로 실행해도 `results.json`이 바이트 단위로 같다(테스트). 남은 한계: 원본 데이터셋 파일은 같은 컴퓨터의 `data/`에 있으므로, 방법이 파일 시스템을 마음대로 읽을 수 있으면 정답에 닿을 수 있다. 실행 환경 격리(§7.1)는 v0.3(LLM·에이전트 방법) 전에 구현한다.
  - 정규식 규칙은 주석을 지운 코드에 적용한다. `where: string` 규칙은 **문자열 리터럴 안에만** 적용하고, `string_match`가 있으면 그 패턴에 맞는 리터럴에만 적용한다. `protected_strings`(HTTP 헤더 이름 `X-…`, 알고리즘 이름, 속성 키)에 맞는 리터럴은 바꾸지 않는다. **(v0.1 구현, I-03)** 처음 구현은 모든 문자열의 범주 단어를 바꿔서 xss 455개 파일의 `"X-XSS-Protection"` 헤더 이름이 `"X-op-Protection"`으로 바뀌었다(프로그램 의미 변경). 지금은 `"Problem executing …"`과 `"… Test … executed"` 진단 메시지에만 적용한다. 문자열 규칙이 바꾼 리터럴은 원문(ID는 가림)과 횟수를 `results.json`(`sanitize.changed_string_literals`)과 `atb sanitize` 출력으로 내서 사람이 확인한다.
  - **(v0.1 구현, I-09)** 엄격 단서에 테스트명 접두어 자체(`BenchmarkTest`)를 추가했다. weakrand 493개 파일의 `"BenchmarkTest".length()`(클래스 이름에서 번호를 잘라 내는 식)는 `"Case".length()`로 바꿔 식의 의미를 유지한다.
  - 단서 탐지는 **엄격(strict)**과 **참고(advisory)**로 나눈다. DoD의 "0건"은 엄격 단서(테스트명 패턴, `/<범주>-NN` 경로, `testcode`, `CWE-<번호>`)에 적용한다. 참고 단서(`vuln|safe|good|bad|flaw|fixed` 어휘, 문자열 속 범주 이름, 문자열 속 true/false)는 일반 코드에도 나오므로 건수를 보고하고 사람이 본 뒤 규칙을 정한다.
  - **실데이터 결과**(BenchmarkJava 1.2, 커밋 `10dfcc54`, 2026-11-29, 리뷰 반영 후): 2,740개 파일, 라인 수 불일치 0, 엄격 단서 0건이다. 규칙 적중은 테스트명 8,932, 서블릿 범주 경로 2,956, `testcode` 2,740, 진단 메시지 범주 이름 2,633, `Test Case` 1,654, `"BenchmarkTest"` 접두어 493건이다. 문자열 규칙이 바꾼 리터럴은 22종 2,502건이고, 모두 진단 메시지와 접두어 리터럴이다. 남은 참고 단서는 2,439건이다. 문자열 속 범주 단어 455건은 보호한 `"X-XSS-Protection"`이다. 나머지는 데이터 흐름의 일부인 문자열 상수(`"safe"`, `"moresafe"`, `"alsosafe"`, `"safe!"`, `" SafeStuff"`)와 `BadPaddingException`, 쿠키 진단 문자열의 true/false다. 문자열 상수를 바꾸면 프로그램 의미가 달라질 수 있어 v0.1에서는 두고, LLM 방법을 넣는 v0.3 전에 처리 방식을 정한다 ⚠️.
  - **v0.1에서 못 한 것**: 정제본 컴파일 검사와 정제 전후 스캔 결과 일치 검사. 구현 환경에 JDK, Maven, SpotBugs가 없었다. `results.json`에 "not performed in v0.1"로 표시한다.

**분할 (누수 통제)**

- **그룹 분할**: 결과 단위가 아니라 **템플릿 그룹** 단위로 나눈다. OWASP Benchmark는 테스트 케이스별 (범주, 소스 유형, 싱크 API, 전파 패턴)을 정적으로 추출해 그룹을 만든다 🔶(템플릿 구조의 공개 설명이 없다. 추출 가능성은 v0.1 데이터 조사에서 확인한다, §4.1). 같은 그룹은 dev와 test 중 한쪽에만 들어간다. Juliet은 머리 주석의 (CWE, `Template File`)을 그룹으로 한다 ✅(Java 템플릿 175종). 흐름 변형 번호는 층화 변수로 쓴다.
- **근접 중복 검사**: 정제본 기준으로 정규화 코드 해시와 토큰 n-gram Jaccard 유사도(임계값은 v0.1에서 분포를 보고 정함)를 계산한다. dev–test 사이의 근접 중복 쌍 수를 분할 명세에 기록하고, 임계값을 넘는 쌍은 같은 쪽으로 옮긴다.
- `dev`(공개, 프롬프트 튜닝, 규칙 사전확률과 특징 기반 모델 학습, 임계값 결정) / `test`(최종 보고) / `heldout`(일부 범주·CWE 전체를 빼 둔 세트, RQ5).
- 분할 단위, 시드, 누수 검사 결과는 `specs/splits/README.md`에 적는다.
- **(v0.1 구현)** `split/groups.py`, 명세 `specs/groups/benchmark-java.yaml`.
  - 정제본에서 정규식 목록으로 정적 서명(소스 API, 싱크 API, 전파 태그)을 뽑는다. 목록은 BenchmarkJava의 API 출현 빈도를 세어 작성했다.
  - 기본 그룹 키는 (범주, 소스, 싱크)다. 설계의 대체안(범주 × 싱크)에 소스를 더했다. 설계 원안의 전파 패턴은 넣지 않았다(아래 비교).
  - **(v0.1 구현, I-02) 분할은 범주와 레이블 구성으로 층화한다.** 처음 구현은 범주와 케이스 수만 맞춰서, 싱크가 레이블을 정하는 weakrand의 TP 비율이 dev 0.17, test 0.72로 갈렸다. 지금은 범주마다 큰 그룹부터, 케이스·TP·FP 각각의 목표 몫에 대한 남은 부족분(그룹 구성으로 가중)이 큰 쪽에 그룹을 놓는다. 시드는 같은 크기 그룹의 순서만 정한다. 분할 요약에 범주별 dev/test TP 비율과 최대 차이(`max_tp_rate_gap`)를 내고, 이 값을 사전 등록에 넣는다. 정답(데이터셋의 참/거짓)은 분할 구성에만 쓰고 방법에는 주지 않는다. 레이블과 1:1인 싱크(weakrand의 `secure-random`)도 소스가 다른 그룹이 여럿이라 양쪽에 나뉜다.
  - 근접 중복은 같은 범주 안, 다른 그룹 사이의 토큰 5-gram Jaccard로 찾는다. 임계값 이상인 쌍의 그룹은 합친 뒤 다시 배정한다.
  - 분할 기록은 `specs/splits/`가 아니라 실행 산출물 `results/<run_id>/split.json`(그리고 `atb split --out`)에 남긴다. 공개 분할 목록을 고정하는 일은 사전 등록(§2.1) 때 한다.
  - **실데이터 결과**(시드 20261129, dev 비율 0.5, 리뷰 반영 후): 기본 그룹은 347개다. 크기는 1~56이고 중앙값은 6이다. 싱크를 못 찾은 케이스는 0이다(XSS 13건 때문에 지역 `PrintWriter` 패턴을 추가했다). ID를 가린 뒤 임계값 0.9에서 근접 중복 쌍은 51쌍이고, 병합 뒤 그룹은 320개(dev 156, test 164)다. dev는 1,378건, test는 1,362건이며 분할을 가로지르는 근접 중복 쌍은 0이다. 범주별 TP 비율 차이는 최대 0.086(ldapi, 59건)이고 weakrand는 0.43 / 0.46이다.
  - **(v0.1 구현, I-01) 누수는 그룹 분할로 줄지만 없어지지 않는다.** 모든 실행이 두 대조군을 함께 보고한다. 둘 다 "도구 없이 얻는 J"를 재는 **누수 바닥값**이다.
    - (a) 도구 정보 0 대조군: 규칙을 CWE당 하나로 합치고, level을 `warning`으로, rank를 −1로, 흐름 길이를 0으로 고정한 결과로 각 방법을 다시 평가한다.
    - (b) 최근접 이웃 레이블 전이: 같은 범주에서 토큰 5-gram Jaccard가 가장 높은 학습 케이스의 레이블을 쓴다.
    - 실데이터 dev→test 최근접 이웃 J(`atb split`으로 계산)는 그룹 키에 따라 다음과 같다.

      | 그룹 키 | 병합 후 그룹 | dev/test 케이스 | 최대 TP 비율 차이 | 최근접 이웃 J |
      |---|---|---|---|---|
      | (범주, 소스, 싱크) | 320 | 1,378 / 1,362 | 0.086 | 0.385 |
      | (범주, 소스, 싱크, 전파 태그) | 2,021 | 1,369 / 1,371 | 0.033 | 0.394 |
      | (범주, 싱크) | 33 | 1,714 / 1,026 | 0.917 | 0.187 |

    - 전파 태그를 넣어도 누수가 줄지 않는다. (범주, 싱크)는 누수가 작지만 그룹이 너무 굵어서 기저율과 분할 크기가 깨진다. 그래서 v0.1 기본 키는 (범주, 소스, 싱크)로 두고, 누수 바닥값을 모든 보고서에 함께 적는다. 키와 근접 중복 임계값의 확정은 사람의 표본 검토와 함께 사전 등록 전에 한다 🔶.
    - dev 단계의 최근접 이웃 J는 dev 안 교차 검증 접기 사이에서 계산하고, test 레이블을 쓰는 dev→test 값은 test 단계와 `atb split`에서만 낸다.
  - 다른 그룹과의 최대 유사도 분포(ID를 가린 뒤)는 p50 0.77, p90 0.86, p99 0.94다. 템플릿 코드가 공통 뼈대를 공유하기 때문이다. 임계값 0.9는 잠정값이다. 서명이 실제 템플릿과 얼마나 맞는지는 검증하지 않았다 🔶.

**섭동 세트 (RQ5)**

- 정제 뷰에 식별자 일관 치환, 무관 코드 삽입, 함수 순서 변경을 더해 "공개 원본과 문자열이 다른" 판본을 만든다.
- 이 섭동은 문자열만 바꾸고 템플릿의 의미 패턴은 그대로 둔다. 따라서 원본 대비 하락폭(ΔJ)은 **오염 효과의 하한**으로만 해석한다. 오염 자체의 추정은 §5.7의 대조군과 탐침으로 한다.

### 5.7 오염 대조군과 암기 탐침

- **Post-cutoff 세트**: 평가 모델 중 가장 늦은 학습 컷오프 이후 공개된 GHSA reviewed 권고 중 FIX 참조 커밋이 있는 것으로 CVEfixes와 같은 방식의 약한 정답을 만든다. CVEfixes v1.0.8은 2024-07-23까지의 CVE만 담으므로 ✅ 2025~2026년 모델에게는 **컷오프 이전(오염 가능) 세트**로 본다.
- **신규 작성 테스트 케이스**: 범주당 약 10개를 평가 직전에 새로 작성해 평가가 끝날 때까지 공개하지 않는다. 작성 시점 해시를 사전 등록에 포함한다.
- **암기 탐침**(모델별로 실행, 결과는 RQ5와 함께 보고):
  1. 이어 쓰기: Benchmark/Juliet 파일의 앞부분 k줄을 주고 다음 줄을 생성하게 해 원문과의 정확 일치율을 잰다.
  2. 이름 → 정답: 테스트명(예: `BenchmarkTest00001`)만 주고 범주와 취약 여부를 묻는다. 우연 수준(범주 빈도, 기저 TP 비율)보다 높으면 정답 암기의 증거로 본다.
  3. 원본 뷰 vs 정제 뷰 성능 차이.
- 해석: 탐침 적중률이 높은 모델의 Benchmark/Juliet 결과는 "오염 가능"으로 표시하고, post-cutoff 세트와 신규 작성 세트 결과를 함께 제시한다.

## 6. 평가 지표 정의

표기: 결과 집합 F, 결과 f. 정답 레이블 y(f) ∈ {TP, FP}(`incidental`/`unknown`/`data-skew`는 기본 채점에서 제외). 트리아지 출력 ŷ(f) ∈ {keep, suppress, review}. 클러스터링 출력 C(예측), 정답 클러스터 G.

### 6.1 T3 오탐 판정 (RQ2)

이진 채점에서 `review`는 `keep`으로 본다(사람이 보게 되므로 숨기지 않음). 혼동행렬의 각 칸은 keep(순수)과 review를 나눠 센다.

```
TP_k = |{y=TP, ŷ=keep}|    TP_r = |{y=TP, ŷ=review}|    FN_s = |{y=TP, ŷ=suppress}|
FP_k = |{y=FP, ŷ=keep}|    FP_r = |{y=FP, ŷ=review}|    TN_s = |{y=FP, ŷ=suppress}|
KEEP_TP = TP_k + TP_r      KEEP_FP = FP_k + FP_r          R = TP_r + FP_r
```

| 지표 | 정의 |
|---|---|
| **FP Reduction Rate (FPRR)** | TN_s / (KEEP_FP + TN_s) |
| **TP Loss Rate (TPLR)** | FN_s / (KEEP_TP + FN_s). **안전 지표. 모든 표에 FPRR과 짝으로 보고** |
| **Youden J** | FPRR − TPLR. TPR − FPR과 같다(TPR = 1 − TPLR, FPR = 1 − FPRR). OWASP Benchmark 공식 점수는 이 값을 0~100으로 정규화한 것이다 ✅. 본 벤치마크는 0~1 척도로 보고하고 ×100 값도 함께 적는다 |
| **Precision@keep** | KEEP_TP / (KEEP_TP + KEEP_FP). 트리아지 전 정밀도 P₀ = \|TP\|/\|F\|와 함께 보고 |
| **MCC** | (KEEP_TP·TN_s − KEEP_FP·FN_s) / √((KEEP_TP+KEEP_FP)(KEEP_TP+FN_s)(TN_s+KEEP_FP)(TN_s+FN_s)). 분모가 0이면 정의하지 않음(N/A로 보고) |
| **Review Rate** | R / \|F\| |
| **Triage Cost** | Cost(λ) = λ · FN_s + (KEEP_TP + KEEP_FP). 사람 검토 1건 = 1(keep과 review 모두 사람이 보므로 한 번씩만 셈), 숨긴 TP 1건 = λ. λ ∈ {10, 100, 1000} 곡선으로 보고 |
| **Constrained FPRR** | TPLR ≤ τ(τ = 0.01, 0.05)를 만족하는 임계값 중 최대 FPRR. **점수 p_tp를 내는 방법만.** 임계값은 dev에서 정하고 test에 적용한다. test에서 관측한 TPLR과 그 95% 상한도 함께 보고한다 |
| **Brier score** | (1/N) Σ (p(f) − 1[y=TP])². **p_tp를 내는 방법만.** `review` 출력이어도 p_tp가 있으면 포함한다 |
| **ECE** | Σ_m (\|B_m\|/N) · \|ȳ(B_m) − p̄(B_m)\|. B_m은 p_tp 기준 등간격 10구간, ȳ(B_m) = 구간 안의 실제 TP 비율, p̄(B_m) = 구간 안의 평균 p_tp. **p_tp를 내는 방법만** |

- p_tp를 내지 않는 방법(이진 출력만)은 Brier, ECE, Constrained FPRR을 "N/A"로 표시한다. 0으로 채우지 않는다.
- LLM의 p_tp는 (a) 출력 스키마의 수치 확신도 또는 (b) k회 투표 비율이다. 어느 쪽인지 방법 ID에 표시한다.
- 집계: 범주(CWE)별 macro 평균과 전체 micro를 함께 보고한다. 표본이 최소치(§6.5)에 못 미치는 범주는 macro에서 빼고 따로 표시한다.

### 6.2 T1 중복 제거 (RQ1)

결과 쌍 집합 P_pred = {(f,g) : f≠g, 같은 예측 클러스터}, P_gold도 같은 방식.

| 지표 | 정의 |
|---|---|
| **Pairwise P / R / F1** | P = \|P_pred ∩ P_gold\| / \|P_pred\|, R = \|P_pred ∩ P_gold\| / \|P_gold\|, F1 = 2PR/(P+R) |
| **B³ P / R / F1** | P = (1/N) Σ_f \|C(f) ∩ G(f)\| / \|C(f)\|, R = (1/N) Σ_f \|C(f) ∩ G(f)\| / \|G(f)\| |
| **ARI** | 조정 랜드 지수(보조) |
| **Over-merge Rate** | 예측 클러스터 중 정답 클러스터 둘 이상을 섞은 비율. **TP 클러스터를 FP 클러스터에 합친 경우(TP masking)를 따로 센다** |
| **Reduction Ratio** | 1 − \|C\| / N. 정답 기준값(1 − \|G\|/N)과 함께 보고 |
| **Tracking Accuracy** (시점 간) | 정답 상태 {new, matched, absent}와 예측 상태의 일치 비율. 예측의 `unchanged`/`updated`는 matched로 합친다. 상태별 혼동행렬도 보고 |
| **Fingerprint Stability** | §5.2(b) 표에서 "포함"인 섭동 종류 t마다 S_t = \|{같은 문제 쌍 중 fp(f) = fp(f′)}\| / \|같은 문제 쌍\|. 파일 이동·이름 변경은 제외 |

### 6.3 T2 우선순위 (RQ3)

| 지표 | 정의 |
|---|---|
| **nDCG@k** | DCG@k = Σ_{i=1..k} (2^{rel(π_i)} − 1) / log₂(i+1), nDCG@k = DCG@k / IDCG@k. k ∈ {10, 50, 10%} |
| **AP** | (1/\|R⁺\|) Σ_{i: rel(π_i)>0} Precision@i |
| **Recall@k%** | 상위 k%가 담은 관련 결과 비율(k ∈ {5, 10, 20}) |
| **Effort@Recall80** | 관련 결과의 80%를 담는 최소 목록 비율 |

- 동점 처리: 같은 점수끼리는 무작위 순서의 기대값으로 계산한다.

### 6.4 운영 지표 (RQ4)

| 지표 | 정의 |
|---|---|
| Cost / 1k findings | 입출력 토큰 × 공개 단가(측정일 기록). 로컬 모델은 GPU 시간 |
| Latency p50/p95 | 결과당 지연(배치, 동시성 기록) |
| Run-to-run Agreement | 같은 설정 k=3회 실행에 대해 **단순 일치율**(세 실행의 판정이 모두 같은 결과의 비율)과 **Fleiss κ**를 함께 보고한다. 모든 판정이 한 범주에 몰려 기대 일치도가 1이면 κ는 정의되지 않으므로 "N/A"로 표시한다(유병률 역설). 결정론적 방법의 요구 조건은 **단순 일치율 = 1.0**이다 |
| Unsupported Claim Rate | LLM 판정 근거 중 결정론적으로 검사할 수 있는 주장(인용한 파일·라인·함수·변수가 실제 입력에 있는가)이 틀린 비율 |
| Parse Failure Rate | 정해진 출력 스키마를 따르지 않은 응답 비율(해당 결과는 `keep`, p_tp 없음) |

### 6.5 통계와 표본 크기

- **클러스터 단위**: OWASP Benchmark는 **템플릿 그룹**(§5.6), Juliet은 (CWE, 흐름 변형), CVEfixes·post-cutoff·SCA는 **저장소**. v0의 "범주 단위"는 Java에서 클러스터가 11개뿐이라 버린다.
- 신뢰구간: 클러스터 부트스트랩 95% CI(10,000회, 시드 고정). 클러스터 수가 30 미만이면 CI를 "불안정"으로 표시한다.
- **방법 간 비교**: 같은 test 세트에서 **클러스터 단위 쌍체 부트스트랩**(두 방법의 지표 차이를 클러스터 재표본마다 계산)과 **클러스터 단위 쌍체 순열 검정**(클러스터마다 두 방법의 레이블을 교환)으로 한다. 결과 단위 McNemar 검정은 독립 가정이 깨지므로 쓰지 않는다.
- 다중 비교: 확증 가설 집합 안에서 Holm 보정.
- 동등성: TOST(두 단측 검정), 한계는 §2.1.
- **최소 표본(사전 계산)**:
  - TPLR ≤ τ를 주장하려면, 손실 0건일 때 95% 상한(3/n, rule of three)이 τ 이하가 되어야 한다. 따라서 **τ = 0.01은 test TP ≥ 300건, τ = 0.05는 ≥ 60건**이 필요하다. (v0.1 구현: 상한은 단측 Clopper–Pearson 정확 계산이다. 손실 0건일 때 정확한 최소 n은 τ = 0.01에서 299, τ = 0.05에서 59다. 3/n 기준은 이보다 1건씩 보수적이므로 계획 수치는 그대로 둔다.) 클러스터 효과를 고려해 설계 효과(design effect)를 v0.1 dev 데이터로 추정하고 그만큼 늘린다.
  - J 차이 0.05를 검출(검정력 0.8, α = 0.05)하는 데 필요한 결과 수는 dev 세트의 쌍체 차이 분산으로 사전 등록 때 계산한다(이항 분산 최댓값 기준으로는 쌍당 수백~천 건 규모가 예상됨 ⚠️ 실측 전).
  - 범주별 macro 지표는 범주 test TP와 FP가 각각 ≥ 20일 때만 계산한다. OWASP Benchmark Java의 작은 범주(xpathi 35건, ldapi 59건 ✅)는 분할 후 이 조건을 못 맞출 수 있으므로 "표본 부족"으로 따로 표시한다.
  - SCA 우선순위: test 양성(KEV 신규 등재) ≥ 30건. 못 미치면 판정 보류(H5).
- 모든 지표를 CWE별, 도구별, 데이터셋별로 분해해 보고한다.

## 7. 실험 설계와 기준선

### 7.1 공통 인터페이스 (개념)

```
Triager.dedup(findings, ctx)       -> list[Cluster]
Triager.judge(findings, ctx)       -> list[{finding_id, decision: keep|suppress|review, p_tp: float|None, rationale_refs[]}]
Triager.rank(findings, ctx)        -> list[{finding_id, score}]
ctx = { code_view: sanitized|perturbed|original (read-only), allowed_context: none|snippet|function|file|repo, budget }
```

- 방법은 정답, 채점기, 분할 목록, 테스트명, 오라클 스냅샷에 접근할 수 없다(실행 환경에서 경로 분리, 네트워크 기본 차단. LLM API만 허용 목록으로 연다).
- **(v0.1 구현, I-19)** 방법이 받는 `CodeView`는 ID를 가린 정제본과 정적 서명(소스, 싱크, 전파 태그)이다. 서명에는 데이터셋 범주가 없고, 싱크 목록은 **도구가 보고한 CWE**의 범주에서 고른다. 경로 격리와 네트워크 차단 같은 실행 환경 분리는 아직 없다(v0.1 방법은 모두 저장소 안 순수 Python 함수다).

### 7.2 기준선과 비교 방법

**T1 중복 제거**

| ID | 방식 | 설명 |
|---|---|---|
| `dd-none` | 하한 | 중복 제거 안 함 |
| `dd-exact` | 규칙 | (tool, rule_id, uri, start_line) 완전 일치 |
| `dd-fp` | 규칙 | SARIF `fingerprints` → `partialFingerprints` → Appendix B 방식 지문(도구, 규칙 ID, 경로, 라인 제외 내용 해시) 순서로 사용 |
| `dd-loc-cwe` | 규칙 | 같은 파일, 라인 거리 ≤ w(dev에서 결정), CWE 정규화 일치 → 도구 간 |
| `dd-sarif-sdk` | 외부 | SARIF SDK `match-results-forward`(New/Absent/Unchanged ✅). 매칭 알고리즘 세부는 v0.2에 관찰 🔶 |
| `dd-tool-alias` | 규칙(SCA) | 도구가 출력에 담은 ID·alias만으로 합집합-찾기 + purl 정규화 |
| `dd-embed` | ML | 결과 메시지 + 코드 창 임베딩, 블로킹 후 거리 임계 클러스터링 |
| `dd-llm-pair` | LLM | `dd-loc-cwe` 블로킹으로 후보 쌍을 만들고 LLM이 같은 문제인지 판정 → 연결 요소 |
| `oracle-osv-alias` | **상한(비교 제외)** | 고정 스냅샷의 대칭화·폐포 alias. 정답 생성 규칙과 같으므로 상한으로만 표시 |

**T3 오탐 판정**

| ID | 방식 | 설명 |
|---|---|---|
| `fp-keep-all` | 하한 | 모두 keep |
| `fp-tool-level` | 규칙 | 도구가 낸 `level`/`rank`/규칙 정밀도 메타데이터 임계. **v0.1은 `level`만**(rank·규칙 정밀도 메타데이터는 v0.2, I-18) |
| `fp-rule-prior` | 규칙(통계) | dev에서 (tool, rule_id)별 정밀도를 추정(베타 사전분포로 평활)해 p_tp로 씀 |
| `fp-feat-lr` | ML(통계) | 경고·코드 특징(규칙, CWE, 경로 깊이, 메서드 길이, 흐름 길이, 소스·싱크 API 토큰 등 정제 뷰에서 계산 가능한 것만) + 로지스틱 회귀. **v0.1은 규칙, CWE, level, 서명, 호출 이름, 파일 줄 수 구간, 흐름 길이 구간**(경로 깊이·메서드 길이는 v0.2, I-18). **Kang et al.이 지적한 누출 특징(정답 비율을 담는 특징)은 쓰지 않는다.** 그룹 분할 dev에서만 학습 |
| `fp-multi-tool` | 규칙 | 같은 클러스터를 보고한 도구 수(합의) |
| `fp-llm-0shot` | LLM | 결과 + 코드 창(±N줄) |
| `fp-llm-ctx` | LLM | + 함수 전체 + `codeFlows` 경로의 각 단계 코드 |
| `fp-llm-cwe` | LLM | + CWE별 판정 체크리스트(본 프로젝트 작성, MIT) |
| `fp-llm-vote` | LLM | 위 방식 k회 샘플 다수결, p_tp = 투표 비율 |
| `fp-llm-agent` (v0.6+) | LLM | 정제된 저장소를 읽기 전용 도구로 탐색. 호출 수 예산 고정 |
| `fp-hybrid` | 규칙+LLM | `fp-rule-prior`가 확실한 구간은 그대로 두고 불확실 구간만 LLM |

**T2 우선순위**

| ID | 방식 | 설명 |
|---|---|---|
| `rk-random` | 하한 | 무작위(시드 고정, 기대값 보고) |
| `rk-level` / `rk-cvss` | 규칙 | SAST level·rank / SCA CVSS 기본 점수 |
| `rk-epss` | 규칙 | T 시점 EPSS(모델 버전 기록) |
| `rk-lex` | 규칙 | EPSS 구간 → CVSS → 직접 의존성 우선의 사전식 정렬 |
| `rk-fp-score` | 규칙/LLM | T3의 p_tp × CWE 등급 |
| `rk-llm` | LLM | 목록 단위 LLM 정렬(창 크기 고정, 슬라이딩). T는 모델 컷오프 이후(§5.5) |

- 모델: 상용 API 모델 1~2개 + 로컬 실행 가능한 오픈 가중치 모델 1~2개. 구체 모델은 v0.3에 정하고 모델 ID(스냅샷), 공시 학습 컷오프, 날짜, 매개변수를 기록한다.
- 프롬프트는 버전 관리하고 해시로 식별한다. 튜닝과 임계값 결정은 dev에서만 한다.
- **(v0.1 구현) T3 기준선 세부** (`triagers/rule.py`):
  - 공통: 결정 임계값은 dev 점수의 인접한 서로 다른 값의 **중간점** 중에서 dev J를 최대로 하는 값이다. 동점이면 더 낮은 임계값(더 많이 keep)을 고른다. 개선이 없으면 모두 keep한다. 임계값을 dev 표본 그대로(교차 적합 없이) 고르므로 dev 성능은 낙관적이다. 보고는 test로만 한다.
  - `fp-tool-level`: level 점수 none 0 < note 1 < warning 2 < error 3. p_tp를 내지 않는다.
  - `fp-rule-prior`: p = (tp + a·m) / (n + a). (tool, rule_id)별 dev TP 수 tp와 결과 수 n, dev 전체 TP 비율 m, a = 2. dev에 없던 규칙은 m이다.
  - `fp-feat-lr`: 특징은 규칙, CWE, level, 정적 서명(소스, 싱크, 전파 태그), 정제본의 호출 이름 집합, 파일 줄 수 구간, 흐름 길이 구간이다. dev에서 2회 이상 나온 특징만 쓴다. L2(λ = 1) 로지스틱 회귀를 배치 경사하강 300회로 학습한다(순수 Python, 결정론적). 파일·프로젝트 단위의 정답 비율을 담는 특징은 없다.
  - `fp-multi-tool`과 LLM 방법은 v0.1에 없다. 존재하지 않는 방법 ID를 실험 파일에 쓰면 실행이 실패한다.
- **(v0.2 구현, V-01) 스캔과 정제본의 대응**:
  - `atb scan`(정제본 모드)은 `.scan.json`에 솔트 해시, 정제 명세 해시, 캐시 키, 스캔 트리 해시를 남긴다.
  - `atb run`은 현재 데이터 폴더의 솔트나 명세가 다르면 실패한다.
  - 기록이 없는 SARIF라도 결과의 절반 미만(`min_mapped_fraction`, 기본 0.5)만 테스트 케이스에 대응되면 실패한다. 예전에는 모든 결과가 out-of-scope가 되어 N/A뿐인 결과가 종료 코드 0으로 나왔다.
  - run_id에 결과 → 테스트 케이스·레이블 대응의 해시를 넣는다. 결과 폴더는 이 검사가 통과한 뒤에만 만든다.
- **(v0.2 구현, V-03) LLM 예산**:
  - 한 실행에서 방법마다 `LLMSession` 하나(공급자, 예산, 사용량)를 모든 fold가 공유한다.
  - 상한은 **데이터 폴더 단위 누적**이다. 실제 호출마다 `<data_dir>/cache/llm/ledger.jsonl`에 호출·토큰·USD를 적고, 실행을 시작할 때 합산한다.
  - 실행의 합계는 `results.json`의 `llm_usage`에 남는다.
  - `provider: anthropic`은 `model`과 `prices`가 없으면 시작하지 않는다. 설정은 환경 변수로만 읽는다(`.env` 파일은 읽지 않음).
- **(v0.2 구현, m-04)** 30분 상한은 스캔 1회 단위다. CodeQL은 DB 생성이 남긴 시간만 분석에 준다.
- **(v0.2 구현) T1 기준선** (`dedup/core.py`, `atb t1 prepare|run`):
  - `dd-none`, `dd-exact`, `dd-fp`, `dd-loc-cwe`를 구현했다(창 5줄). `dd-fp`는 SARIF `fingerprints` → `partialFingerprints` → 자체 지문 순서로 쓴다. 자체 지문은 (도구, 규칙, URI, 공백 정규화한 해당 줄 내용, 같은 키 안 순번)의 해시다. 도구 지문은 (도구, 규칙, URI)로 범위를 좁힌다.
  - 정답은 섭동 기록에서만 만든다(§5.2). 시점 간은 7가지 섭동을 케이스마다 시드 해시로 고른다: 줄 삽입, 메서드 순서, 포맷, 무관 코드, 지역 변수 이름, 파일 삭제(absent), 다른 케이스 덧붙이기(new).
  - 구성적 세트는 같은 범주의 케이스 둘을 한 파일에 둔다. 두 번째 케이스는 첫 클래스 뒤의 비공개 클래스가 된다.
  - **한계**: 두 번째 케이스가 수십 줄 뒤에 붙으므로, §5.2a의 "같은 CWE를 가까운 라인에 두는 경우"는 아직 만들지 않았다. 그래서 이 세트에서 `dd-loc-cwe`는 과병합을 보이지 않는다(v0.3에 메서드 단위 끼워 넣기로 보완).
  - **(v0.2 구현, m-08) 구성적 세트와 설계의 차이**:
    - (1) 별도 메서드가 아니라 뒤에 붙인 비공개 클래스다.
    - (2) 같은 범주 쌍만 있다.
    - (3) 합성 후 컴파일·원래 정답 유지 검사가 없다.
    - 그 결과 BenchmarkJava에서 구성적 세트의 표가 순환적 위생 검사의 표와 **모든 지표에서 같다**. "기준선과 독립인 정답"이 아직 아무것도 판별하지 못한다는 뜻이다.
    - v0.3에서 메서드 단위 끼워 넣기(가까운 라인), 다른 CWE 쌍, 합성 전후 같은 도구·같은 메서드 결과 유지 검사를 넣는다. 그 전까지 README의 구성적 세트 수치에 이 사실을 적는다.
  - **(v0.2 구현, m-06, m-07) 시점 간 채점 정의**:
    - **짝 일치(`pair_accuracy`, = `tracking_accuracy`)**: 결과마다 한 번씩 센다(기준·개정 합집합). 개정 결과는 예측 짝이 정답 짝과 같거나 둘 다 "new"면 맞다. 기준 결과는 정답 짝에 연결되었거나 둘 다 "absent"면 맞다.
    - **상태 일치(`state_accuracy`)**: §6.2의 원래 정의다. 짝과 무관하게 상태 {matched, new, absent}만 비교한다.
    - 둘 다 보고하고, 섭동 종류별로도 나눠 보고한다.
    - Fingerprint Stability `overall`은 지문이 유지되어야 하는 섭동(줄 삽입, 메서드 순서, 포맷, 무관 코드, 다른 케이스 덧붙이기)만 쓴다. 지역 변수 이름 변경은 "도구 구현에 따라 다름"이므로 `supplementary`로 따로 낸다. 섭동을 적용하지 못한 케이스(`none`)는 빼고 건수를 보고한다.
    - 샘플 케이스에는 두 번째 메서드(`doGet`)를 넣어 메서드 순서 섭동이 모든 케이스에 적용되게 했다.
  - `dd-sarif-sdk`, `dd-embed`, `dd-llm-pair`, SCA `dd-tool-alias`는 없다.
  - T1은 정제하지 않은 원본 파일에서 돈다. T1 방법은 표시된 줄 말고는 코드를 읽지 않고, 비밀 솔트에 묶인 이름을 쓰지 않아야 결과가 설치 간에 같기 때문이다.
- **(v0.2 구현) T2 기준선** (`scoring/rank.py`, `atb run`의 `ranking`):
  - `rk-random`(모든 점수 동점 → 무작위 순서 기대값), `rk-level`(level, 다음 rank), `rk-fp-score[<방법>]`(T3 방법의 p_tp)을 구현했다.
  - 관련도는 T3 정답의 TP = 1, FP = 0이다. 동점은 시드 고정 200회 섞기의 평균이다.
  - KEV 기반 SCA 우선순위(§5.5)와 `rk-epss`, `rk-cvss`, `rk-lex`, `rk-llm`은 v0.5 범위로 남는다.
- **(v0.2 구현) LLM** (`triagers/llm.py`, 방법 ID `fp-llm-0shot`, 프롬프트 `fp-llm-0shot/v1`):
  - 공급자 인터페이스 아래에 두 공급자가 있다.
    - `mock`: 요청 SHA-256로 기록된 응답을 재생한다. 없는 요청은 오류다.
    - `anthropic`: Messages API. `ATB_ALLOW_PAID_API=1`, API 키, 호출·토큰·비용 상한 세 가지가 모두 있어야 시작하고, 호출 **전에** 예산을 검사한다.
  - 응답은 `<data_dir>/cache/llm`에 내용 주소로 캐시한다. 파싱 실패는 keep, p_tp 없음으로 처리해 Brier·ECE·Constrained FPRR에서 뺀다. `uncertain`은 review다.
  - 샘플의 mock fixture(351건)는 `scripts/make_llm_fixture.py`의 **고정 규칙이 만든 것이고 모델 출력이 아니다.** 실제 API 호출은 v0.2에서 한 번도 하지 않았다. 실제 모델 결과는 없다.
  - 도구 정보 0 대조군은 LLM에 대해 돌리지 않는다(새 모델 호출이 필요하다). k=3 반복, 지연 계측, `fp-llm-ctx/cwe/vote`, 에이전트형은 v0.3에 한다.
- **튜닝 예산 공정성**: 기준선과 LLM 방법에 같은 dev 세트를 쓰고, 각 방법의 튜닝 시도 횟수(프롬프트 판본 수, 하이퍼파라미터 탐색 수)를 기록해 함께 보고한다.

### 7.3 실험 매트릭스와 비용 추정

**뷰(입력 통제)**: `sanitized`(기본), `perturbed`, `original`. 스캔은 정제본에서 한 번 하고(§5.6), 정제가 라인을 보존하므로 `original` 뷰는 같은 결과 위치에 원본 코드를 보여 준다. `original` 뷰는 오염·단서 효과 측정용이며 **LLM 방법에만** 쓴다.

**v0.3 기본 매트릭스 (표본 설계를 기본값으로)**

```
데이터셋 {BenchmarkJava, BenchmarkPython}                      (Juliet은 v0.3에서 CWE 부분집합 ≤ 10개)
× 공개 층 도구 {SpotBugs+FSB | Bandit}                           (로컬 층은 사용자 선택)
× T3 LLM 방법 {0shot, ctx, cwe, vote}                            = 4
× 모델 4
× 뷰 {sanitized(k=3), perturbed(k=1), original(k=1)}             = 5 호출/결과/방법/모델
× test 표본: 데이터셋당 층화 600 결과                            (전수 평가는 기준선만)
```

**호출 수와 토큰 추정 (가정 표시)**

| 항목 | 값 | 근거 |
|---|---|---|
| 결과 수(데이터셋당 test 표본) | 600 | 설계값(범주·그룹 층화). §6.5 최소 표본(TP ≥ 300)을 맞추도록 TP를 과대표집하고 가중치로 보정 |
| T3 호출 수 | 2 데이터셋 × 600 × 4 방법 × 4 모델 × 5 = **96,000** (`fp-llm-vote`는 k=3 표본을 재사용하므로 추가 호출 없음으로 계산하면 약 72,000) | 계산 |
| 호출당 입력 토큰 | 0shot ~1.5k, ctx/cwe ~4k ⚠️ | 가정(v0.1 dev 측정으로 대체) |
| 호출당 출력 토큰 | ~0.3k ⚠️ | 가정 |
| 총 입력 토큰 | 약 2.5억(72,000 호출) ~ 3.3억(96,000 호출) 토큰 규모 ⚠️ | 위 가정의 곱(방법 평균 ~3.4k 토큰) |
| T1 `dd-llm-pair` | 후보 쌍 수 × 모델 × k. 블로킹 후 쌍 수를 v0.2에 측정해 추가 | — |
| 금액 | 아래 **"비용 추정(추정치)"** 표. 계산식은 호출당 입력/출력 토큰 가정 × 호출 수 × 공식 단가다. 실행 구성의 비용 상한은 이 표의 상단값으로 둔다 | 공식 가격 페이지(조회일 2026-11-29) |

**비용 추정 (추정치, 조회일 2026-11-29)**

> 이 표는 **추정치**다. 토큰 수(호출당 입력 ~3.4k, 출력 ~0.3k)는 위의 가정 값이고 측정값이 아니다. 단가는 조회일의 공식 가격 페이지 값이며 바뀔 수 있다. **v0.1 dev 파일럿에서 모델별 토큰 수(각 제공자의 토큰 계산 기능으로 측정)를 재고, v0.3 모델 선정 때 그날 단가로 다시 계산해 이 표를 갱신한다.** 갱신 전에는 이 값을 예산 확정에 쓰지 않는다.

매트릭스의 "모델 4" 중 상용 API 3개를 제공자마다 하나씩 대표로 골랐다. 네 번째는 오픈 가중치 모델로, 비용 대신 GPU 시간을 기록한다. 모델당 호출 수는 전체의 1/4이다.
- 호출: 18,000(낮은 값) ~ 24,000(높은 값)
- 입력 토큰: 61.2M ~ 81.6M
- 출력 토큰: 5.4M ~ 7.2M

| 모델 ID (공식 표기) | 입력 $/MTok | 출력 $/MTok | 표준 가격 추정 (낮음 ~ 높음) | Batch 50% 할인 시 | 출처 |
|---|---|---|---|---|---|
| `claude-sonnet-5-5` (Anthropic) | 2 | 10 | $176 ~ $235 | $88 ~ $118 | platform.claude.com/docs/en/about-claude/pricing ("50 percent discount on both input and output tokens") |
| `gpt-6.2-sol` (OpenAI) | 2 | 10 | $176 ~ $235 | $88 ~ $118 | developers.openai.com/api/docs/pricing (272K 입력 토큰 이하 구간. 초과하면 입력 2배·출력 1.5배이나 이 설계의 호출은 해당 없음) |
| `gemini-4-argon` (Google) | **4** | **20** | $353 ~ $470 | $176 ~ $235 | aistudio.google.com/docs/pricing. 2026-11-30까지는 $2/$10이고 **2026-12-01부터 $4/$20**이다. 실행은 그 뒤이므로 인상 후 값을 쓴다. 출력 단가에 thinking 토큰이 포함된다 |
| **3개 합계** | | | **$706 ~ $941** | **$353 ~ $471** | |

민감도(같은 표본, 3개 합계):
- **출력 토큰 5배**(호출당 ~1.5k, 추론·thinking 토큰이 출력으로 과금되는 경우): 표준 약 $1,570 ~ $2,093.
- **토크나이저 차이**: Anthropic 문서에 따르면 Claude 4.7 이후 모델은 같은 텍스트에 약 30% 더 많은 토큰을 낸다 ✅. 토큰 가정은 모델별로 측정해야 한다. Claude 행만 30% 늘리면 표준 합계는 약 $759 ~ $1,011이다.
- **상위 모델로 바꿀 때**(참고): `claude-opus-5-5`($4/$20)는 모델당 $353 ~ $470, `gpt-6.2-astra`($8/$40)는 모델당 $706 ~ $941이다.
- 이 합계는 T3 LLM 방법만 계산한 것이다. T1 `dd-llm-pair`, 암기 탐침, `fp-llm-agent`(v0.6 이후)는 v0.2 이후 쌍 수와 에이전트 단계 수를 측정해 추가한다.

- 실행 구성 파일에 **비용 상한**과 **호출 수 상한**을 두고, 넘으면 층화 표본을 줄인다(범주별 최소 n 유지). 실제 표본 크기를 결과에 적는다.
- 오픈 가중치 모델은 토큰 비용 대신 GPU 시간을 기록한다.
- Juliet C/C++ 전체(64,099 케이스 ✅)는 LLM 평가 대상으로 쓰지 않는다. CWE 부분집합 + 층화 표본으로만 쓴다.

## 8. 아키텍처와 디렉터리 구조

### 8.1 파이프라인

```
 fetch ──▶ sanitize ──▶ build(필요 시) ──▶ scan(도구 컨테이너, 로컬 빌드) ──▶ SARIF / SCA JSON ──▶ normalize ──▶ Finding JSONL
 (고정 SHA,  (단서 제거,     (Java 바이트코드)    (도구·규칙·DB 스냅샷 고정)          │                 (SARIF 검증,         │
  sha256)    라인 보존,                                                              │                  CWE 정규화)         │
             섭동 생성)                                                              ▼                                       ▼
                                                                        public-profile export          triager(s): dedup / judge / rank
 gold-build: Benchmark CSV / Juliet 구조 / 합성 기록 / 수정 커밋 대응 / OSV 오라클 / 섭동 기록 ──▶ gold JSONL ──┐       │
                                                                                                               ▼       ▼
                                                                                         score: dedup / fp / rank / ops
                                                                                                               ▼
                                                                                             report (JSON + Markdown/HTML)
```

- 스캔과 트리아지를 분리한다. 스캔 결과를 한 번 만들어 고정하면 트리아지 실험은 스캔 없이 반복할 수 있다.
- 공개 층 스캔 결과는 **공개 프로파일 SARIF**(§4.5-4)로만 릴리스 아티팩트에 담는다. 로컬 층 결과는 공개하지 않는다.
- SARIF 검증: 공식 JSON 스키마 검증을 통과하지 못한 출력은 원인을 기록하고, 정규화 단계의 허용 범위(예: 누락된 선택 필드)를 명시한다.
- 결정론 CI(§9.3)는 **고정된 공개 프로파일 SARIF 픽스처**로만 돈다. CI에서 분석 도구를 실행하지 않는다.

### 8.2 디렉터리 구조 (계획)

```
appsec-triage-bench/
├── DESIGN.md  README.md  LICENSE  NOTICE  CONTRIBUTING.md  SECURITY.md  CITATION.cff
├── pyproject.toml  uv.lock
├── .github/workflows/                   # 결정론 CI(고정 SARIF 픽스처만), 린트, 단위 테스트
├── docker/
│   ├── Dockerfile.base                  # 오케스트레이터(베이스 이미지 digest 고정)
│   └── tools/Dockerfile.<tool>          # 도구별. 이미지 배포 안 함, 사용자가 빌드. CodeQL용 없음
├── prereg/                              # 사전 등록 가설 문서(해시를 태그로 고정)
├── src/appsec_triage_bench/
│   ├── cli.py                           # atb fetch|sanitize|build|scan|normalize|gold|triage|score|report|run
│   ├── datasets/                        # 레지스트리, 다운로더(SHA/sha256 검증)
│   ├── sanitize/                        # 언어별 단서 제거(라인 보존), 섭동·합성 생성(기록 포함), 단서 탐지
│   ├── scan/                            # 도구 어댑터(public/local 층), DB 스냅샷 관리, 출력 수집
│   ├── model/                           # Finding, Cluster 스키마
│   ├── normalize/                       # SARIF 파서·검증, level/rank 기본값 절차, SCA 어댑터, CWE 정규화
│   ├── export/                          # SARIF 공개 프로파일 변환, 코드 n-gram 잔존 검사
│   ├── osv/                             # 스냅샷 로더, alias 대칭화·폐포, 버전 범위 평가기
│   ├── gold/                            # benchmark.py, juliet.py, composite.py, fixcommit.py, sca_oracle.py, perturb_gold.py
│   ├── triagers/
│   │   ├── base.py
│   │   ├── rule/                        # dd-*, fp-*, rk-* 규칙·통계 기준선
│   │   └── llm/                         # 프롬프트, 제공자 어댑터, 응답 캐시, 출력 스키마
│   ├── probes/                          # 암기 탐침
│   ├── scoring/                         # dedup.py, fp.py, rank.py, ops.py, stats.py
│   └── report/
├── specs/
│   ├── datasets/*.yaml                  # 출처 URL, 커밋 SHA, 파일 sha256, 라이선스 메모
│   ├── tools/*.yaml                     # 도구 버전, 층, Dockerfile 해시, 규칙 세트 버전, DB 스냅샷, 실행 인자
│   ├── standards/VERSIONS               # SARIF, OSV, CWE, CVSS 명세 문서 버전, GHSA/KEV/EPSS 스냅샷
│   ├── sarif/public-profile.yaml
│   ├── cwe/{benchmark-java,benchmark-python,juliet}.yaml
│   ├── sanitize/*.yaml
│   ├── perturb/expected-behavior.yaml   # §5.2(b) 섭동별 기대 지문 동작
│   ├── splits/{dev,test,heldout}.txt  splits/README.md
│   └── prompts/
├── experiments/*.yaml                   # 실행 구성(방법, 모델, 매개변수, 시드, 비용·호출 상한)
├── docs/                                # annotation-guide, metrics, related-work, interpreting-results, codeql-local.md
├── third_party/LICENSES/
├── tests/                               # 단위 테스트 + 채점기 골든 테스트 + 고정 SARIF 픽스처(공개 프로파일)
├── data/    (gitignore)
├── scans/   (gitignore)
├── cache/   (gitignore)
└── results/ (gitignore; 공개 결과는 releases/로 승격)
```

**v0.1에 실제로 있는 것 (v0.1 구현)**: 위 계획과 다른 점만 적는다.
- 있음: `pyproject.toml`, `uv.lock`, `.python-version`, `.env_template`, `NOTICE`, `SECURITY.md`, `.github/workflows/ci.yml`.
- `src/appsec_triage_bench/`에 있는 것: `cli.py`, `pipeline.py`, `manifest.py`, `report.py`, `model.py`, `cwe.py`, `util.py`, `datasets/fetch.py`, `normalize/sarif.py`, `gold/benchmark.py`, `sanitize/{javalex,java}.py`, `split/groups.py`, `triagers/rule.py`, `scoring/{fp,stats}.py`, `export/public_profile.py`, `schemas/*.json`.
- `specs/`에 있는 것: `datasets/`, `standards/`, `sanitize/`, `groups/`, `cwe/benchmark-java.yaml`, `sarif/public-profile.yaml`. 그 밖에 `experiments/`, `examples/sample/`(합성 샘플), `scripts/make_sample_fixture.py`, `tests/`가 있다.
- 아직 없음: `docker/`, `prereg/`, `scan/`, `osv/`, `triagers/llm/`, `probes/`, `docs/`, `CONTRIBUTING.md`, `CITATION.cff`, `specs/{tools,prompts,perturb,splits}/`, `specs/standards/VERSIONS`. 표준 버전은 `specs/standards/*.yaml`에 개별 명세로 둔다.
- `specs/groups/`는 계획에 없던 것으로, 템플릿 그룹 서명 규칙을 담는다(§5.6).
- **(v0.2 구현) 추가된 것**:
  - 코드: `src/appsec_triage_bench/scan/{runner,tools}.py`(계획의 `scan/`), `dedup/{perturb,core,run}.py`(계획의 `gold/composite.py`·`perturb_gold.py`·`scoring/dedup.py`를 한 패키지로 묶음), `scoring/rank.py`, `triagers/llm.py`(계획의 `triagers/llm/`을 한 파일로), `annotate.py`.
  - 규칙과 명세: `rules/semgrep/`(자체 규칙), `rules/codeql/`(쿼리 선택), `specs/tools/`(도구 명세, 의존성 잠금 파일).
  - 기타: `docs/annotation-guide.md`, `examples/sample/{t1,llm}/`, `scripts/make_llm_fixture.py`.
- 여전히 없는 것: `docker/`(공식 이미지를 digest로 쓰므로 자체 Dockerfile이 필요 없었다), `prereg/`, `osv/`, `probes/`, `CONTRIBUTING.md`, `CITATION.cff`.

### 8.3 실사용 트리아지 `atb triage` (v0.3)

v0.3에서 벤치마크 옆에 **사용자 자신의 SARIF**를 처리하는 경로를 더했다. 벤치마크의 기준선(§7.2)과 달리 정답이 없는 환경에서 쓰므로, 학습 없이 설명 가능한 규칙만 쓴다. 자세한 내용은 `docs/triage.md`에 있다.

```
SARIF 여러 개 ──▶ 읽기·검증 ──▶ 경로 해석 ──▶ 지문(atb1) ──▶ 묶기(issue) ──▶ 점수 ──▶ 기준선 비교 ──▶ 판정 반영 ──▶ triage.json / report.md / report.html / triaged.sarif / 종료 코드
 (gzip 가능)  (구조 검사)    (--repo,          (줄 내용 해시)  (도구 간 상호      (우선순위,   (new/unchanged/  (decisions,
                             strip-prefix,                     최근접, CWE 계열)  FP 가능성)   updated/absent)  규칙 이력)
                             접미사 일치)
```

설계 결정과 이유:

1. **지문은 줄 내용 기반**이다(도구, 규칙, 파일, 공백 정규화한 줄, 같은 줄 내용의 순번). 줄 번호를 쓰면 위에 줄이 하나만 늘어도 모든 결과가 새것이 된다. 도구 고유 지문은 도구마다 의미가 다르다. CodeQL의 줄 해시는 파일을 가리지 않는다(§7.2 v0.2 사실). 그래서 줄 내용을 읽을 수 없을 때만 대안으로 쓴다.
2. **도구 간 병합은 상호 최근접**일 때만 한다. T1의 `dd-loc-cwe`는 단일 연결이라 결과 하나가 다른 도구의 결과 둘을 이어 붙일 수 있었다. 사용자 보고서에서 과병합은 진짜 취약점을 가리는 손실(TP masking, §6.2)이므로 보수적으로 묶는다.
3. **점수는 손으로 정한 가중치**이고, 기여한 신호를 모두 기록한다. 정답이 있는 데이터는 벤치마크뿐인데, 벤치마크에는 테스트 코드나 억제 주석 같은 맥락 신호가 없다. 그래서 학습한 가중치는 실제 코드에 맞을 근거가 없다. 대신 사용자의 판정(`--decisions`)이 쌓이면 규칙별 오탐 비율이 반영된다(`rule-history`).
4. **알려진 도구 CWE 차이를 표로 고친다.** 예: Bandit의 eval은 CWE-78이다. 원래 CWE는 결과에 남긴다. 벤치마크 쪽에도 같은 표가 CWE 대응표에 있다(`tool_rule_cwe`). 벤치마크 쪽 표는 정답 레이블에 영향을 주므로 명시적인 데이터로 둔다.
5. **출력 SARIF는 이슈당 결과 하나**다. 다른 도구의 위치는 `relatedLocations`에 넣는다. GitHub에 같은 문제가 도구 수만큼 경고로 뜨지 않게 하려는 것이다. GitHub 업로드 제약(상대 경로, 위치·시작 줄, 규칙 참조, 파일당 한도)은 매 실행 검사한다.
6. **안전**: SARIF의 텍스트는 신뢰하지 않는다. HTML은 이스케이프하고, 스크립트를 쓰지 않으며, CSP로 외부 자원을 막는다. `../`로 저장소 밖을 가리키는 경로는 읽지 않는다. 네트워크를 쓰지 않는다.
7. **결정론**: 같은 입력이면 출력이 바이트 단위로 같다(CI 검사). 소요 시간은 표준 오류로만 낸다.

검증: 오프라인 단위 테스트(합성 SARIF), 공개 OSS 3개의 실제 도구 출력(`docs/real-world-validation.md`), OWASP Benchmark 정답에 대한 점수 AUC(`docs/triage.md`). 정답 대비 정확도는 판정이 없으면 우연 수준(AUC ≈ 0.5)이다. 이것은 한계로 보고한다.

## 9. 재현성

### 9.1 고정(pinning) 대상

| 대상 | 고정 방식 |
|---|---|
| 대상 코드 | 저장소 커밋 SHA + 파일별 SHA-256. 검증 실패 시 중단 |
| 정제·섭동·합성 | 규칙 파일 해시 + 시드. 변형 기록(원본 위치 ↔ 변형 위치)을 산출물로 저장 |
| 분석 도구 | Dockerfile 해시 + 베이스 이미지 digest + 도구 버전 + 규칙/쿼리 팩 버전 + 실행 인자. 이미지는 배포하지 않으므로 사용자 빌드 결과의 digest를 매니페스트에 기록 |
| **SCA 도구 취약점 DB** | 도구별 DB 스냅샷 파일의 SHA-256과 생성 시각(trivy-db, grype-db, OSV-Scanner 오프라인 DB, Dependency-Check 데이터 디렉터리). **스캔은 오프라인 모드로만 한다.** GHSA 오라클 스냅샷과 같은 날짜(±1일)에 받은 DB를 쓰고, 날짜 차이를 매니페스트에 기록. 도구별 옵션은 아래 표(✅, 2026-11-29 공식 문서·소스) |

**SCA 도구별 오프라인 실행 방법**

| 도구 | 스냅샷 받기 | 오프라인 스캔 | 주의 |
|---|---|---|---|
| Trivy | `--download-db-only`, `--download-java-db-only`. DB 위치는 `--cache-dir`(기본 사용자 캐시 디렉터리의 `trivy/`, `db/` 아래 `trivy.db`, `metadata.json`) | `--skip-db-update --skip-java-db-update --skip-check-update --offline-scan`. 버전 확인과 원격 측정을 모두 막으려면 `--skip-version-check --disable-telemetry`를 함께 쓴다("using only one of them is not sufficient") | 문서 제목은 "Connectivity and Network considerations"다. 기본 동작은 인터넷 연결을 전제로 한다 |
| Grype | `grype db import FILE`. URL의 `checksum` 매개변수로 다이제스트를 검증할 수 있다 | `GRYPE_DB_AUTO_UPDATE=false`, `GRYPE_DB_VALIDATE_AGE=false`(기본 최대 나이 120시간이라 과거 스냅샷은 이 설정이 필요), `GRYPE_DB_CACHE_DIR` | 별도 air-gap 안내 페이지는 찾지 못했다(설정 문서와 소스로 확인) |
| OSV-Scanner | `--offline-vulnerabilities --download-offline-databases`. 생태계별 `all.zip`(`osv-vulnerabilities.storage.googleapis.com/<ECOSYSTEM>/all.zip`). 위치는 `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY` | `--offline`. 소스상 `offline-vulnerabilities=true`, `no-resolve=true`를 함께 켠다. 문서: "No network connection is required" | 커밋 단위 스캔은 오프라인에서 지원하지 않는다. `--offline-vulnerabilities`만 쓰면 전이 의존성 해석이 네트워크를 쓸 수 있다 |
| Dependency-Check | 갱신 실행 한 번으로 데이터 디렉터리를 만든다. NVD API 2.0(`services.nvd.nist.gov/rest/json/cves/2.0`)을 쓴다. 9.0.0부터 데이터 피드 대신 API를 쓴다 | `--noupdate`(NVD, hosted suppressions, RetireJS 갱신 중단). `--retireJsForceUpdate`, `--hostedSuppressionsForceUpdate`는 쓰지 않는다. OSS Index는 자격 증명이 없으면 자동으로 꺼진다 | "offline mode"라는 이름의 절은 없다. 위 조합으로 오프라인 동작을 구성하고, v0.3에서 네트워크를 차단한 컨테이너로 실제 동작을 검증한다 |
| pip-audit | — | **오프라인 모드 없음.** 취약점 서비스는 `pypi`(기본), `osv`, `esms`이고 모두 원격 API다 | 스냅샷 날짜에만 실행하고 실행 시각을 기록한다. 오프라인 DB가 없어 재현할 수 없으므로 pip-audit 결과는 **탐색적**으로만 쓰고 확증 판정에 넣지 않는다 |
| 표준 | SARIF 2.1.0 Errata 01 JSON 스키마 파일 해시, OSV 스키마 버전(1.9.2 ✅), CWE 버전(4.21 또는 5.0), CVSS v4.0 명세 문서 버전(1.2 ✅) |
| 취약점 데이터 | GHSA 저장소 커밋 SHA, KEV 스냅샷 날짜와 파일 해시, EPSS 점수 날짜와 모델 버전 |
| Python 의존성 | `uv.lock` |
| LLM | 제공자, 모델 ID(스냅샷), 공시 학습 컷오프, temperature, top_p, max_tokens, seed(지원 시), 프롬프트 해시, 호출 날짜 |
| 난수 | 분할, 부트스트랩, 무작위 기준선, 섭동, 합성의 시드 |

### 9.2 외부 서비스 의존과 장애 시 동작

| 서비스 | 쓰는 단계 | 장애 시 동작 |
|---|---|---|
| GitHub(코드, GHSA, KEV) | fetch | 재시도 후 중단. 이미 받은 스냅샷은 해시 검증만으로 재사용 |
| EPSS 과거 점수 저장소 / API | fetch(T2) | 1차는 `empiricalsec/epss_scores`의 날짜별 파일, 2차는 API `date=YYYY-MM-DD` ✅. 재시도 후 중단. 날짜 지정 값만 쓰고, 현재 점수로 대체하지 않음 |
| SCA 도구 DB 배포처 | DB 스냅샷 받기 | 스냅샷을 받은 뒤에는 스캔이 오프라인이므로 영향 없음 |
| NVD API (Dependency-Check) | DB 갱신 | Dependency-Check 9.0.0+는 NVD API를 쓴다 ✅. API 키는 필수가 아니지만 README가 "**highly** encouraged"라고 권고한다. 키가 없으면 갱신이 "extremely slow"하고, 키 하나로 여러 빌드를 돌리면 403 제한에 걸릴 수 있다 ✅. 키는 사용자가 직접 발급해 환경 변수로 넣고 매니페스트에는 기록하지 않는다. 갱신은 스냅샷 시점에만 하고, 실패하면 Dependency-Check를 해당 실행에서 뺀 뒤 매니페스트에 기록 |
| PyPI JSON API / OSV API (pip-audit) | scan | pip-audit는 오프라인 모드가 없다 ✅. 실패하면 pip-audit를 해당 실행에서 뺀다(탐색적 도구라 확증 결과에 영향 없음) |
| LLM API | triage | 지수 백오프 재시도. 최종 실패는 Parse Failure와 따로 "API failure"로 기록하고 `keep`으로 처리. 실패율 > 1%면 실행을 무효로 표시 |

### 9.3 실행 매니페스트

모든 실행은 `results/<run_id>/manifest.json`을 남긴다(위 고정값 전부, git 커밋(저장소 생성 후), 입력 해시, 명령, 시각, 호스트 정보, 외부 서비스 오류 기록). (v0.1 구현: 호스트 정보는 OS와 CPU 아키텍처만 남긴다. 호스트 이름, 사용자 이름, 절대 경로는 공개 시 문제가 될 수 있어 넣지 않는다. 도구·DB 스냅샷·LLM 항목은 해당 기능이 생기면 채운다.) 보고서의 모든 수치는 run_id로 추적할 수 있어야 한다.
- **(v0.1 구현, I-11, I-12, I-16)**
  - 모든 산출물의 경로는 작업 폴더 기준 상대 경로이고, 폴더 밖 파일은 `external:<파일 이름>`으로 적는다. 명령 인자의 절대 경로도 같은 방식으로 바꾼다.
  - `run_id`는 경로가 아니라 역할별 **내용 해시**(실험, 데이터셋·정제·그룹·CWE 명세, 공개 프로파일, SARIF, 있으면 SARIF 스키마·CWE XML·사전 등록 파일, `uv.lock`)와 단계, 패키지 코드 해시로 정한다.
  - manifest에는 `uv.lock`의 SHA-256과 설치된 **모든** 배포판의 버전을 적는다.
  - 정제된 소스(GPL 유래)는 결과 폴더가 아니라 `<data_dir>/cache/sanitized/`에 쓴다. 결과 폴더의 `publishable.json`은 파일마다 공유 가능(`results.json`, `report.md`, `manifest.json`, `decisions/`, `public/`, `views.sample.json`)과 로컬 전용(`findings.jsonl`, `gold.jsonl`, `split.json`)을 이유와 함께 나눈다.

### 9.4 결정론

- **(v0.1 구현)**
  - `results.json`, `report.md`, `findings.jsonl`, `gold.jsonl`, `split.json`, `decisions/*.jsonl`, 공개 프로파일 SARIF는 같은 입력에서 바이트 단위로 같다.
    - JSON은 키를 정렬하고, 실수는 소수 6자리로 반올림한다. NaN은 금지하고 N/A는 `null`로 쓴다.
    - 난수는 `random.Random(seed)`와 SHA-256 기반 해시만 쓴다. Python 내장 `hash()`는 쓰지 않는다.
  - 실행 시각, 플랫폼, git 커밋은 `manifest.json`에만 둔다.
  - `run_id`는 실험·명세·SARIF·(있으면) SARIF 스키마의 해시, 검증된 데이터 해시, 패키지 버전, 패키지 코드 해시로 정한다.
  - 2026-11-29 macOS arm64에서 Python 3.12.13, 3.13.15, 3.14.7로 샘플을 실행했다. 세 버전의 `results.json`이 바이트 단위로 같았다.
  - CI는 Ubuntu에서 같은 실행을 두 번 돌려 바이트를 비교한다. **(I-13)** 샘플 test 단계의 핵심 수치(방법별 FPRR/TPLR/J/MCC와 누수 바닥값)는 `tests/golden/sample-core-metrics.json`에 고정되어 있다. 수치가 바뀌거나 Ubuntu에서 다르게 나오면 테스트가 실패한다. Ubuntu 결과는 CI가 실제로 돌기 전까지 확인하지 않았다 ⚠️.
  - 정제 솔트가 달라도 `results.json`이 같다(§5.6, 테스트).

- 정규화, 정답 생성, 규칙 기준선, 채점기는 같은 입력에 바이트 단위로 같은 출력(JSON 키 정렬)을 내야 한다. CI에서 고정 SARIF 픽스처로 검사한다.
- 스캔 도구는 결정론적이라는 보장이 없다 ⚠️. 같은 설정으로 2회 스캔해 결과 집합 차이를 측정하고 보고한다. 트리아지 실험은 고정된 스캔 결과만 쓴다.

### 9.5 LLM 비결정성 대응

- 요청·응답을 내용 주소 캐시에 저장한다(키 = 모델 + 매개변수 + 프롬프트 해시 + 입력 해시). 채점은 캐시만으로 다시 실행할 수 있다.
- temperature 0에서도 k=3회 반복해 Run-to-run Agreement를 보고한다.
- 상용 모델 단종에 대비해 오픈 가중치 모델 결과를 기준선으로 함께 둔다.

## 10. 언어와 의존성 선택 근거

**주 언어: Python (3.12+), 패키지 관리 uv**

| 근거 | 설명 |
|---|---|
| SARIF 처리 | SARIF는 JSON이고 JSON 스키마가 있다 ✅. Python `jsonschema`로 검증할 수 있다(일반 지식). 무거운 SDK 없이 처리 가능 |
| OSV 처리 | OSV 스키마 JSON ✅. 버전 범위 평가는 생태계별 버전 규칙이 필요하다. PyPI는 `packaging`, SemVer는 별도 라이브러리, Maven은 자체 구현 또는 검증된 라이브러리 ⚠️(선택은 v0.3) |
| 도구 실행 | 분석 도구는 Java, OCaml, Go, C++ 등으로 만들어져 있어 어차피 별도 프로세스·컨테이너로 실행한다 |
| LLM 연동 | 주요 제공자 SDK와 로컬 추론 서버 클라이언트가 Python을 1급으로 지원한다(일반 지식) |
| 분석과 통계 | 부트스트랩, 순열 검정, TOST, 순위 지표, 로지스틱 회귀. 후보 라이선스 ✅(2026-11-29, GitHub API·LICENSE 원문): polars MIT(py-2.2.0), duckdb MIT(v2.0.1), numpy BSD-3-Clause(`LICENSE.txt`, v2.5.5. API 표시는 NOASSERTION), scipy BSD-3-Clause(v1.18.1), scikit-learn BSD-3-Clause(1.9.1) |
| 코드 정제 | 언어별 파서가 필요하다. tree-sitter MIT(v0.27.2), `py-tree-sitter` MIT(v0.27.0), `tree-sitter-java`·`tree-sitter-python` MIT ✅. 문법 패키지 버전은 착수 시 `uv.lock`으로 고정 |
| 기여 장벽 | 보안 연구자에게 익숙하다 |

검토했지만 고르지 않은 대안:

- **.NET(SARIF SDK)**: SARIF 처리가 가장 완전하다(MIT ✅). 그러나 LLM·통계 생태계 비용이 크다. 필요한 기능(시점 간 매칭)만 CLI로 감싸 외부 기준선으로 쓴다.
- **Go**: OSV-Scanner와 같은 생태계라 버전 비교 로직을 재사용할 수 있다. 그러나 벤치마크의 병목은 처리량이 아니다.

의존성 원칙: 런타임 필수 의존성은 Apache-2.0/MIT/BSD 계열만. LGPL/GPL 도구는 별도 프로세스로만 실행하고 배포하지 않는다.

## 11. 윤리와 안전

1. **허가된 대상만**: 공개 OSS(OSI 라이선스)와 합성 테스트 코드만 스캔한다. 스캔은 정적 분석(코드와 매니페스트 읽기)뿐이며, 어떤 운영 시스템에도 요청을 보내지 않는다. 의도적 취약 앱도 실행하지 않는다(v1.0 이전).
2. **실데이터 금지**: 기업·개인의 비공개 코드, 실제 스캔 결과, 실제 사고·티켓 데이터를 받지 않는다. 기여된 데이터는 출처와 라이선스를 증명해야 하며, 증명할 수 없으면 거부한다.
3. **익스플로잇 없음**: 정답 구성에 PoC나 익스플로잇을 만들지 않는다. LLM 프롬프트에 익스플로잇 작성을 요구하지 않고, 출력 스키마에 그런 필드를 두지 않는다.
4. **우연히 발견한 미공개 취약점**: 고정 커밋의 실제 OSS에서 알려지지 않은 취약점으로 보이는 결과가 나오면 (a) 최신 버전에도 남아 있는지 확인하고, (b) 남아 있으면 해당 프로젝트의 SECURITY.md 절차로 비공개 보고하며, (c) 수정·공개 전까지 해당 결과를 공개 데이터와 보고서에서 뺀다. 절차는 `SECURITY.md`(v0.1)에 적는다.
5. **LLM 전송 범위**: LLM API에는 공개 코드와 공개 권고 정보만 보낸다. 사용자 환경 정보(호스트명, 절대 경로, 토큰)가 프롬프트에 섞이지 않도록 경로를 상대 경로로 바꾸고 전송 전에 검사한다.
6. **오남용 고려**: "오탐으로 판정되기 쉬운 취약 코드" 같은 회피 패턴을 의도적으로 만들어 공개하지 않는다. 섭동과 합성은 의미 보존 변형과 기존 테스트 케이스 조합에 한정한다. 신규 작성 테스트 케이스는 기존 범주의 전형적 패턴만 담는다.
7. **결과 해석 책임**: 결과는 공개 벤치마크 조건에서의 상대 비교다. 보고서에 TPLR, 정답 강도, 오염 표시를 항상 함께 적는다.
8. **도구 약관 준수**: 약관이 제한하는 도구(CodeQL)와 규칙(Semgrep, Opengrep 규칙)은 로컬 층으로 분리하고, 사용자가 각자 약관에 동의하게 한다(§4.3).

## 12. 위험과 한계 (타당성 위협 포함)

| 위험 | 설명 | 대응 |
|---|---|---|
| **정답–기준선 순환** | 정답 생성 규칙과 기준선 규칙이 같으면 결과가 미리 정해진다 | 도구 간 dedup 정답은 합성 세트와 사람 주석으로(§5.2a). SCA 오라클은 상한으로만 표시하고 방법에 주지 않음(§5.2c). 새 기준선을 추가할 때 정답 규칙과의 동일성 검토를 체크리스트에 둔다 |
| **합성 벤치마크 편향** | OWASP Benchmark와 Juliet은 작고 정형화된 코드다 | 실제 코드(CVEfixes, post-cutoff)를 따로 보고. 결론을 데이터셋별로 한정 |
| **학습 데이터 오염** | 공개 코드와 정답 CSV가 학습에 쓰였을 수 있다 | 정제 뷰, 섭동, post-cutoff 세트, 신규 작성 세트, 암기 탐침(§5.7). 섭동 ΔJ는 하한으로만 해석 |
| **LLM 사전 지식에 의한 시점 누출** | T2-SCA에서 LLM이 T 이후 악용 사실을 학습으로 알 수 있다 | T를 모델 컷오프 이후로(§5.5). 컷오프 공시가 없는 모델은 공개일을 상한으로 보고, 해석 시 명시 |
| **분할 누수** | 같은 템플릿이 dev와 test에 들어가면 사전확률·특징 모델·프롬프트가 부풀려진다 | 템플릿 그룹 분할 + 근접 중복 검사(§5.6). 템플릿 구조 추출이 불가능하면 범주×싱크 API 그룹으로 대체하고 그 사실을 적는다 |
| **단서 정제의 부작용** | 정제가 코드 의미나 도구 결과를 바꿀 수 있다 | 컴파일·결과 일치 검사. 결과가 바뀐 케이스는 제외하고 목록 공개 |
| **합성 세트의 부자연스러움** | 여러 테스트 케이스를 합친 파일은 실제 코드와 다르다 | 사람 주석 쌍 표본(실제 코드)을 함께 보고. 합성 세트 결과는 "통제 조건"으로 표시 |
| **약한 정답 노이즈** | 수정 커밋 대응 규칙은 TP를 놓치거나 잘못 붙인다 | 사람 검토 표본으로 노이즈율 추정, 강한 정답과 분리 보고 |
| **위치 오류 TP** | Benchmark CSV에는 라인이 없다 | 표본 검토로 비율 추정(§5.3) |
| **incidental 결과 제외 편향** | 의도 외 결과를 빼면 실제 운영보다 쉬워진다 | 제외 비율을 보고하고, 표본 검토로 incidental의 TP 비율 추정 |
| **KEV 관측 편향과 희소성** | KEV는 악용 확인된 것만 담고 양성이 드물다(공개 CVE의 약 0.5% ✅) | 대상 집합을 GHSA reviewed 전체로 넓힘, 최소 양성 수 미달 시 판정 보류(§5.5, §6.5) |
| **EPSS 순환성** | EPSS 데이터 파트너에 VulnCheck KEV가 있다 ✅. KEV와 겹치는 악용 신호를 학습했을 수 있어 `rk-epss`가 유리할 수 있다 | 전향적 분할, 모델 버전 기록, 해석 시 명시. EPSS 학습 데이터는 재배포 금지 계약 때문에 공개되지 않는다 ✅ → 순환 정도는 정량화할 수 없음을 한계로 적음 |
| **도구·규칙 라이선스** | CodeQL 약관, Semgrep/Opengrep 규칙 라이선스 | 공개 층·로컬 층 분리. 확증 가설은 공개 층으로만 판정(§4.3) |
| **공개 층 도구의 다양성 부족** | 공개 층 SAST 도구가 언어마다 1개뿐일 수 있다(Java: SpotBugs+FSB, Python: Bandit) | 도구 간 dedup(T1a)은 언어별 도구 2개 이상이 확보될 때만 확증 판정. 부족하면 로컬 층 결과는 탐색적으로만 쓰고, 공개 층 후보(Cppcheck, Flawfinder, PMD 등)를 계속 조사 |
| **자체 규칙 편향** | 자체 Opengrep 규칙 작성자가 Benchmark를 알고 있다 | 사용 시 별도 층으로 분리, 작성 시점 해시, 한계 명시(§4.5-7) |
| **기준선 튜닝 불균형** | LLM 프롬프트에만 공을 들이면 불공정하다 | 같은 dev 세트, 튜닝 시도 횟수 기록·보고 |
| **스캔 비결정성과 DB 시점** | 도구 결과가 실행·DB 시점마다 다르다 | 스캔 결과 고정, DB 스냅샷 고정, `data-skew` 레이블(§5.3, §9.1) |
| **빌드 실패** | SpotBugs와 C/C++ 분석은 빌드가 필요하고 오래된 커밋은 빌드가 잘 안 된다 | v0.4 실제 OSS는 빌드 없는 도구로 한정하고 빌드 파일럿으로 성공률 측정(§13) |
| **1인 프로젝트** | 독립 주석자 확보가 어렵다 | v0.1~v0.3은 결정론적·구성적 정답 위주. 사람 레이블은 v0.4로 미루고 주석자 모집 계획을 둔다(§13) |
| **표준 해석 차이** | 도구마다 `partialFingerprints` 키 이름과 의미가 다르다 | 도구별 지문 키를 명세로 기록하고, 지문 비교는 같은 도구 안에서만 |

## 13. 로드맵

각 마일스톤의 **완료 기준(DoD)**과 **예상 기간**(1인 파트타임, 주 10시간 기준 ⚠️ 추정)을 적는다. 기간은 계획 수립용 추정이며 v0.1 종료 시 실측으로 다시 잡는다.

### v0.1: 기반과 T3 오탐 판정 (Java, 공개 층 규칙·통계 기준선) — 약 8~10주
- 관련 연구 원문 조사(`docs/related-work.md`). §14 미확인 항목 중 v0.1 대상 확인.
- 데이터셋 레지스트리, fetch(SHA/sha256 검증). OWASP Benchmark Java 고정과 빌드.
- **정제 v0**(서블릿 경로, webapp 디렉터리·파일 이름, 테스트명 포함, 라인 보존), **단서 자동 탐지 0건**, 정제 전후 컴파일·결과 일치 검사.
- 템플릿 그룹 추출, 그룹 분할, 근접 중복 검사.
- 공개 층 도구 SpotBugs+FindSecBugs 스캔, SARIF 검증·정규화(level/rank 기본값 절차 포함), **도구별 SARIF 필드 채움표**.
- Benchmark 정답 매칭(§5.3), 데이터셋별 CWE 대응표.
- `fp-keep-all`, `fp-tool-level`, `fp-rule-prior`, `fp-feat-lr` + §6.1 채점기 (`fp-multi-tool`은 공개 층 도구가 2개 이상 확보되는 v0.2부터) + §6.5 클러스터 부트스트랩·순열 검정 + 실행 매니페스트 + 결정론 CI(고정 SARIF 픽스처).
- SARIF 공개 프로파일 변환과 코드 잔존 검사.
- 효과 크기·최소 표본 사전 계산(dev 기반) 후 `prereg/hypotheses-v0.1.md` 고정(해시 태그는 저장소 생성 후).
- **DoD**: `atb run experiments/v0.1-fp-rule.yaml` 한 번으로 FPRR/TPLR/J/MCC 표(CI 포함)가 나오고, 같은 커밋에서 다시 실행하면 같은 수치가 나온다. 단서 탐지 0건, 정제 전후 결과 일치율이 보고된다.

**v0.1 진행 상황 (2026-11-29, 패키지 0.1.0)**

| 항목 | 상태 | 비고 |
|---|---|---|
| 데이터셋 레지스트리, fetch(SHA-256 검증) | ✅ 구현 | 파일·트리 해시가 기준이다. 아카이브 해시 불일치는 `--allow-archive-drift`로만 허용하고, 그때도 내용 해시는 모두 맞아야 한다. tar는 `filter="data"`, zip은 경로 탈출을 검사한다. BenchmarkJava 실제 내려받기·검증을 확인했다 |
| OWASP Benchmark Java 빌드 | ⬜ 미구현 | 구현 환경에 JDK·Maven·Docker 데몬이 없었다 |
| 정제 v0, 단서 자동 탐지 | ✅ 구현 | 실데이터에서 엄격 단서 0건, 라인 불일치 0(§5.6). 문자열 규칙은 진단 메시지로 좁혔고 바뀐 리터럴 목록을 낸다. 솔트는 비밀이다. 참고 단서 2,439건은 남김 |
| 정제 전후 컴파일·결과 일치 검사 | ⬜ 미구현 | 빌드·스캔이 필요하다 |
| 템플릿 그룹 추출, 그룹 분할, 근접 중복 검사 | ✅ 구현 (🔶 검증 전) | 실데이터 기본 347 → 병합 후 320그룹. 레이블 층화(최대 TP 비율 차이 0.086). 누수 바닥값(최근접 이웃 J 0.385)을 보고한다. 그룹 키 확정과 서명 검증은 사람 검토가 필요하다 |
| dev 전용 단계, test 단계의 사전 등록 해시 검사 | ✅ 구현 | `atb run` 기본은 dev 그룹 5-겹 CV. `--phase test`는 `prereg.sha256`이 맞아야 실행된다 |
| SpotBugs+FindSecBugs 스캔 | ⬜ 미구현 | `atb scan` 없음. SARIF는 사용자가 만들어 넣는다 |
| SARIF 검증·정규화(level/rank 기본값) | ✅ 구현 | 구조 검사는 항상, 공식 스키마 검증(draft-04)은 스키마를 받아 둔 경우에 한다. 합성 샘플 SARIF는 공식 스키마 검증 오류 0 |
| 도구별 SARIF 필드 채움표(실제 출력으로 재확인) | ⬜ 미구현 | 소스 코드 기준 표(§4.3)만 있다 |
| Benchmark 정답 매칭, CWE 대응표 | ✅ 구현 | 범주→CWE 11쌍을 CSV와 대조했다(범주마다 CWE가 하나뿐임) |
| `fp-keep-all`, `fp-tool-level`, `fp-rule-prior`, `fp-feat-lr` | ✅ 구현 | §7.2 "(v0.1 구현)" |
| §6.1 채점기, 클러스터 부트스트랩·순열 검정, Holm | ✅ 구현 | 손으로 계산한 값과 비교하는 단위 테스트 |
| 실행 매니페스트, 결정론 CI(고정 픽스처) | ✅ 구현 | 픽스처는 공개 프로파일 SARIF가 아니라 **직접 만든 합성 SARIF**(가상 도구)다. 실제 도구 출력은 아직 없다. 골든 수치 비교를 추가했다 |
| SARIF 공개 프로파일 변환, 코드 잔존 검사 | ✅ 구현 | 절대 URI 상대화(불가 시 실패), 알림·state·properties 제거, 데이터셋 전체 소스 대비 토큰 8-gram 잔존 검사 |
| 효과 크기·최소 표본 계산, `prereg/hypotheses-v0.1.md` | ⬜ 미구현 | 실제 dev 결과(스캔)가 있어야 한다 |
| 관련 연구 문서 `docs/related-work.md` | ⬜ 미구현 | §3.4에만 있다 |

- 따라서 v0.1 DoD는 **아직 충족하지 않았다.** `atb run experiments/v0.1-fp-rule.yaml`은 SARIF 파일이 없으면 실행되지 않는다. 같은 파이프라인이 합성 샘플(`experiments/sample-fp-rule.yaml`)에서는 끝까지 돌고, 결과도 바이트 단위로 재현된다.
- 남은 일은 순서대로 넷이다. (1) 도구 Dockerfile과 `atb build`/`atb scan`. (2) 실제 SARIF로 필드 채움표 재확인, 정제 전후 일치 검사, 공개 프로파일이 실제 출력에서 충분한지 확인. (3) 그룹 키·근접 중복 임계값 확정(사람 표본 검토). (4) dev 실행 후 표본 크기 계산과 사전 등록.

### v0.2: T1 중복 제거와 데이터 확대 — 약 8주

**v0.2 진행 상황 (2026-11-30, 패키지 0.2.0)**: 원래 v0.2 범위에 과제 요청(실도구, T2 기준선, LLM 인터페이스)을 더해 다시 정했다.

| 항목 | 상태 | 비고 |
|---|---|---|
| 실도구 스캔 `atb scan` (Semgrep CE, CodeQL) | ✅ 실제 실행 | BenchmarkJava 정제본에서 Semgrep 1,964건(44초), CodeQL 3,449건(DB 약 3분 + 분석 약 30초). CodeQL은 로컬 층 |
| 실도구 SARIF로 T3 파이프라인 | ✅ 실제 실행 | dev 단계(그룹 5-겹 CV). test 단계는 사전 등록이 없어 거부됨(의도대로) |
| T1 `dd-none/exact/fp/loc-cwe`, 시점 간·구성적·도구 간 채점 | ✅ 실제 실행 (2차 새 clone 검증에서는 CodeQL 구성적 세트가 30분 상한 초과 ⚠️) | Semgrep 기준 시점 간 정답 상태 합계 2,245건(matched 1,673 + new 281 + absent 291; README의 "1,673 정답 대응"은 이 중 matched 쌍), CodeQL+Semgrep 도구 간·구성적 약 3,800건. 가까운 라인 구성적 세트, `dd-sarif-sdk`는 미구현 |
| T2 `rk-random/level/fp-score`와 §6.3 지표 | ✅ 실제 실행 | SAST 관련도(TP/FP)만. KEV·EPSS는 v0.5 |
| LLM 공급자 인터페이스, mock, opt-in 실제 호출 경로 | ✅ mock만 실행 | **실제 모델 결과 없음.** 실제 API 경로는 가짜 전송으로만 테스트했다 |
| 사람 판정 도구(`atb annotate sample/agreement`, `docs/annotation-guide.md`) | ✅ 도구만 | **사람 레이블 0건(미완)** |
| 그룹 키 확정·사전 등록 | ⬜ | 사람 표본 검토가 필요하다 |
| BenchmarkPython(+Bandit), Juliet | ⬜ | 다음 버전 |
| SpotBugs+FSB, 정제 전후 스캔 일치 검사 | ⬜ | 바이트코드 빌드가 필요하다. 정제 전후 비교는 Semgrep으로 가능하지만 아직 하지 않았다 |
- 구성적 섭동(§5.2b 표), 시점 간 정답, `dd-exact`/`dd-fp`/`dd-sarif-sdk`, Tracking Accuracy, Fingerprint Stability.
- 합성 다중 취약 세트(§5.2a)와 검사.
- BenchmarkPython(+Bandit), Juliet CWE 부분집합(빌드 불필요 도구 우선). Juliet 단서 형식 확인과 정제.
- 정답 배포 정책 결정(§4.5).
- **DoD**: 섭동 종류별 Tracking Accuracy·Stability 표와 Over-merge(TP masking) 목록이 나온다.

### v0.3: LLM 방법과 SCA — 약 10~12주

**v0.3 진행 상황 (2026-12-03, 패키지 0.3.0)**: 저장소 소유자의 목표("실제로 쓸 수 있는 수준")에 맞춰 범위를 바꿨다. 실사용 트리아지(`atb triage`, §8.3)와 도구·데이터 확대를 먼저 했다. 아래의 원래 v0.3 항목(실제 LLM, SCA 오라클)은 v0.4로 옮긴다.

| 항목 | 상태 | 비고 |
|---|---|---|
| `atb triage`: 중복 제거, 기준선 상태, 점수와 이유, 판정, MD/HTML/JSON/SARIF, 종료 코드 | ✅ 실제 실행 | Flask, commons-text, fzf를 두 커밋씩 실제 도구로 스캔해 끝까지 돌렸다. 처리량은 합성 10만 건 12.3초 |
| pre-commit 훅, GitHub Actions 예시 | ✅ pre-commit 로컬 실제 실행 / Actions는 문법만 | GitHub에서는 실행하지 않았다 |
| Bandit, SpotBugs+FSB, gosec, Trivy 어댑터 | ✅ 실제 실행 | 모두 digest 고정이고 `--network none`이다. 설치·DB·의존성 단계만 네트워크를 쓴다 |
| BenchmarkPython + Bandit T3/T2 | ✅ 실제 실행 (dev) | 1,230 케이스, 엄격 단서 0, 라인 불일치 0. Bandit CWE 대응표를 명시했다 |
| SpotBugs+FSB on BenchmarkJava | ✅ 실제 실행 (dev) | 정제본을 javac로 컴파일했고 오류는 0이다. 이것이 정제 후 컴파일 검사를 겸한다. 정제 전후 결과 일치 검사는 아직 하지 않았다 |
| 자체 Semgrep 규칙(Python, Go) | ✅ `semgrep --test` 통과 | 규칙 수가 적다(17, 8). 실제 OSS에서 Go SQL 규칙의 오탐을 찾아 고쳤다 |
| 점수의 정확도 | ⚠️ 측정함, 결과 약함 | 벤치마크 AUC는 판정 없이 0.50/0.53, dev 판정 이력을 넣으면 0.72/0.85다 |
| 실제 LLM, SCA 오라클(GHSA/OSV), 가까운 라인 구성적 세트, 사람 레이블 | ⬜ | v0.4로 미룸 |

- `fp-llm-*`, `dd-llm-pair`, `dd-embed`, 응답 캐시, 비용·지연 계측, k=3 반복. 모델 선정과 단가·컷오프 기록, §7.3 비용 추정을 실측으로 갱신.
- SCA: GHSA 스냅샷, alias 대칭화·폐포 오라클, OSV 범위 평가기, SCA 도구 3~4개 오프라인 스캔(DB 스냅샷 고정), `dd-tool-alias`, 버전 판정 오탐 오라클, `data-skew` 처리.
- **DoD**: RQ2/RQ4 비교표(CI 포함), SCA dedup·FP 표, 캐시만으로 채점을 다시 실행하는 경로.

### v0.4: 실제 코드와 정답 품질 — 약 10주
- **빌드 파일럿**: CVEfixes Java/Python 커밋 50개를 무작위로 뽑아 빌드 성공률과 시간을 측정한다. 이 결과로 범위를 정한다.
- 기본 범위는 **빌드 없이 분석할 수 있는 도구**(Bandit, 빌드 없는 패턴 기반 도구, 로컬 층 Opengrep)로 한정한다. 바이트코드가 필요한 SpotBugs는 파일럿 성공률이 충분할 때만 쓴다.
- CVEfixes 약한 정답 파이프라인, 사람 검토 표본.
- **IAA 연구**: 독립 주석자 2명. 모집 계획: 저장소 공개 후 공개 모집(보안 연구 커뮤니티, 대학 연구실), 주석 가이드와 연습 세트 제공, 기여자 표기(CITATION.cff, 보고서 감사의 글). 2명을 확보하지 못하면 v0.4 IAA를 "1인 + 시간 간격 재주석(intra-rater)"으로 대체하고 한계로 적는다.
- **DoD**: 빌드 파일럿 보고, 합성 vs 실제 코드 결과 비교표, 약한 정답 노이즈 추정치, κ 보고.

### v0.5: 우선순위와 강건성·오염 — 약 8주 + 관측 창(기본 6개월, 다른 작업과 병행)
- T2 정답(SAST 등급, SCA 전향적 KEV), `rk-*` 기준선, `rk-llm`. T 시점 고정 후 관측 창 동안 대기.
- 섭동 세트, 보류 범주, post-cutoff 세트, 신규 작성 테스트 케이스, 암기 탐침(RQ5, H6).
- **DoD**: nDCG/AP/Effort@R80 표(또는 양성 부족 시 판정 보류 보고), 원본·섭동·post-cutoff 성능 비교와 모델별 탐침 결과.

### v0.6~v0.9: 안정화 — 약 3~4개월
- `fp-llm-agent`, `fp-hybrid`. SCA 도달 가능성 소규모 사람 레이블 파일럿.
- 방법 제출 형식(플러그인 패키지 또는 컨테이너 정의) 확정, 제출 가이드.
- 보고서 HTML, 결과 비교 도구. OpenVEX/CSAF VEX 내보내기(선택).
- CodeQL 등 로컬 층 도구의 공개 층 편입 가능성 재검토(법률 검토 결과에 따라).
- 공개 피드백을 반영해 지표 정의를 동결한다.

### v1.0: 벤치마크 동결과 공개
- 사양 동결(데이터셋 커밋, Dockerfile·도구·DB 스냅샷, 표준·스냅샷 버전, 분할, 지표). 이름 `appsec-triage-bench-1.0`.
- 기준 결과 공개, 기술 보고서, CITATION.cff, 결과 아카이브(DOI 발급 서비스 검토 ⚠️).
- **DoD**: 외부 사용자가 문서만 보고 새 트리아지 방법을 제출하고 같은 조건의 점수를 얻을 수 있다.

## 14. 사실 확인 로그

확인일: 2026-11-29(v0 작성, v1 개정 재확인, 같은 날 보강 재확인. 보강 행은 "(보강)"으로 표시). 보강 때 추가로 쓴 방법: SARD zip 원본 내려받기(SHA-256 기록), 도구 저장소의 SARIF 출력 소스 읽기, CISA KEV JSON 피드 집계, Zenodo API, 제공자 공식 가격·모델·약관 페이지, arXiv HTML 본문. 방법: GitHub REST API(`gh api repos/<repo>`의 `license.spdx_id`, `/license`의 LICENSE 원문, `/releases`, `/contents`, `/readme`), 저장소 원본 파일, 표준 원문 웹 열람(SARIF HTML은 내려받아 텍스트 검색), FIRST·MITRE·NIST SARD·OWASP·Semgrep 웹 페이지, arXiv API, 웹 검색(🔶 표시).

| 항목 | 결과 | 상태 |
|---|---|---|
| SARIF 2.1.0 Plus Errata 01 상태·날짜 | OASIS Standard incorporating Approved Errata, 2023-08-28. 기반 2020-03-27 | ✅ |
| SARIF result 속성 조항 | guid 3.27.3, correlationGuid 3.27.4, ruleId 3.27.5, ruleIndex 3.27.6, rule 3.27.7, kind 3.27.9, level 3.27.10, message 3.27.11, locations 3.27.12, fingerprints 3.27.16, partialFingerprints 3.27.17, codeFlows 3.27.18, relatedLocations 3.27.22, suppressions 3.27.23, baselineState 3.27.24, rank 3.27.25, provenance 3.27.29, fixes 3.27.30, occurrenceCount 3.27.31 | ✅ |
| SARIF 기타 객체 조항 | result 3.27, property bag 3.8, artifactLocation 3.4, runAutomationDetails 3.17, toolComponent 3.19, physicalLocation 3.29(contextRegion 3.29.5), region 3.30(snippet 3.30.13), logicalLocation 3.33, suppression 3.35, reportingDescriptor 3.49, reportingConfiguration 3.50 | ✅ |
| SARIF 값 범위 | kind 6값(기본 fail), level 4값, baselineState new/unchanged/updated/absent, suppression.status 3값, rank 0.0~100.0 | ✅ |
| SARIF baselineState `updated` 정의 | 두 실행 모두에서 탐지되었고 "도구가 중요하다고 보는 방식으로" 바뀐 결과 | ✅ (v1 재확인) |
| SARIF rank 기본값 절차 | kind = fail이고 rank가 없으면 level과 같은 절차("warning" 대신 -1.0). 그래도 없으면 -1.0. kind ≠ fail이면 rank 없어야 함 | ✅ (v1 재확인) |
| SARIF Appendix B 내용 | 지문에 도구 이름·규칙 ID·파일 경로 사용 권고(SHOULD), partialFingerprints 반영 권고, 절대 라인 번호 사용 금지 권고(SHOULD NOT) | ✅ (v1, 원문 텍스트 검색) |
| SARIF §3.14.3 / §3.49 / §3.50 본문 | §3.14.3: `run.automationDetails`는 runAutomationDetails(§3.17). `baselineGuid`(§3.14.5)가 있으면 `baselineState`는 그 실행을 기준으로 계산(SHALL). §3.49.3: 규칙 `id`는 안정적이어야 하고(SHALL) 불투명하기를 권고(SHOULD). §3.49.14: `defaultConfiguration`이 없으면 §3.50 기본값. §3.49.15: `relationships`(§3.53, CWE 연결에 쓰임). §3.50.2 `enabled` 기본 true, §3.50.3 `level` 기본 "warning", §3.50.4 `rank` 기본 -1.0. 결과에 level/rank가 없으면 규칙의 값을 쓴다 | ✅ (보강, 원문 텍스트) |
| SARIF 명세 저장소 라이선스 | OASIS IPR Policy, RF on RAND Terms Mode | ✅ |
| OSV Schema 최신 | 1.9.2 (2026-10-13), `ossf/osv-schema` Apache-2.0 | ✅ |
| OSV 관계 의미 | aliases "should be considered" 대칭·전이, upstream 전이·비대칭, related 대칭·비전이 | ✅ (`docs/schema.md`) |
| OSV enum | ranges.type GIT/SEMVER/ECOSYSTEM, severity.type CVSS_V2/V3/V4/Ubuntu, references.type에 FIX 포함 | ✅ (`validation/schema.json`) |
| OWASP Benchmark Java | GPL-2.0, pom version 1.2, CSV 2,740건(true 1,415 / false 1,325), 11개 범주(35~504) | ✅ |
| OWASP Benchmark Java 단서 | `BenchmarkTest00001.java` 27행 `@WebServlet(value = "/pathtraver-00/BenchmarkTest00001")`, `src/main/webapp/`에 `cmdi-00`, `crypto-Index.html` 등 | ✅ (v1) |
| OWASP Benchmark Python | GPL-3.0, CSV 1,230건(true 452 / false 778), **14개 범주**(16~326) | ✅ (v1 집계) |
| OWASP Benchmark 점수 | Youden 지수(TPR − FPR)를 0~100으로 정규화 | ✅ (v1, OWASP Scoring 탭) |
| OWASP Benchmark 템플릿 생성 구조 | 표본 3개 파일에서 소스 → `param` → `bar` 전파 → 싱크 구조를 확인. README·프로젝트 페이지에 생성기·템플릿 목록 설명 없음. "single intentional CWE"만 공식 문구 | 🔶 → v0.1 전수 정적 추출 |
| Juliet C/C++ 1.3 | SARD #112, NSA CAS, 2017-10-01, 64,099 케이스, 118 CWE, 미국 내 저작권 비대상 + 해외 CC0 1.0 | ✅ (v1, SARD 원문) |
| Juliet Java 1.3 | SARD #111, NSA CAS, 2017-10-01, 28,881 케이스, 112 CWE, 같은 라이선스 문구 | ✅ (v1) |
| SARD #109 | "Juliet Java 1.3 with extra support", Paul E. Black, 2017-11-02, 라이선스 문구 없음 | ✅ (v1) → 사용 안 함 |
| Juliet 단서 형식 | #111·#112 zip 원본(§4.1): 머리 주석(`TEMPLATE GENERATED TESTCASE FILE`, `Template File:`, `@description`의 CWE·BadSource·GoodSink, `Flow Variant:`), 함수명 `bad`/`good`/`goodG2B`/`goodB2G`, 주석 `FLAW`/`POTENTIAL FLAW`/`FIX`/`INCIDENTAL`, C/C++의 `OMITBAD`/`OMITGOOD`/`INCLUDEMAIN`. Java 템플릿 175종, Java에는 Ant `build.xml` | ✅ (보강) |
| CVEfixes | 코드 MIT, 데이터 CC BY 4.0(README 배지), v1.0.8(2024-07-30), 2024-07-23까지 CVE | ✅ |
| CVEfixes Zenodo 레코드의 라이선스 필드 | Zenodo API: 데이터 레코드 13118970(v1.0.8, 2024-07-28) `cc-by-4.0`, 코드 레코드 13138703(v1.0.8) `mit-license` | ✅ (보강) |
| GitHub Advisory Database | CC-BY-4.0, OSV 형식, `advisories/{github-reviewed,unreviewed}` | ✅ |
| OSV.dev 집계 데이터 라이선스 | `google.github.io/osv.dev/data/`의 원천별 공시(§4.2). CC-BY 4.0 다수, RustSec CC0(+GHSA 유래분 CC-BY 4.0), Ubuntu·Alpine CC-BY-SA 4.0, Chainguard/Wolfi CC-BY-NC-ND 4.0, Debian·NVD 변환은 표시 없음. GHSA·PyPA LICENSE 원문 CC-BY-4.0 | ✅ (보강) |
| CISA KEV | CC0 1.0 | ✅ |
| KEV 비율 | EPSS FAQ "roughly 0.5% of published CVEs" | ✅ (v1) |
| 연간 KEV 신규 등재 수 | CISA JSON 피드(catalogVersion 2026.11.27, 1,808건) `dateAdded` 집계: 2021 311(초기 일괄 포함), 2022 555, 2023 187, 2024 186, 2025 245, 2026(11-27까지) 324. 라이선스 CC0 1.0(`cisa.gov/.../licenses/kev/license.txt`) | ✅ (보강). GHSA reviewed와의 겹침 비율은 ⚠️ v0.5 실측 |
| EPSS 버전 | v1(2021-04-14), v2 v2022.01.01(2022-02-04), v3 v2023.03.01(2023-03-07), v4 v2025.03.14(2025-03-17), **v5 v2026.06.15(2026-06-15)** | ✅ (v1, FIRST Data 페이지) |
| EPSS 이용 조건 | 무료, 등록 불필요, 출판·제품 사용 시 출처 표시 요청 | ✅ (v1, FAQ) |
| EPSS 과거 점수·API | 2021-04-14부터 `empiricalsec/epss_scores`. API 문서는 `api.first.org/epss/`(엔드포인트 `api.first.org/data/v1/epss`, BETA 표시). 과거 날짜 매개변수는 `date=YYYY-MM-DD`(2021-04-14부터), 30일 시계열은 `scope=time-series`. 예: `?cve=CVE-2021-40438&date=2022-02-28` | ✅ (보강) |
| `empiricalsec/epss_scores` 라이선스 | LICENSE 파일 없음(API `license: null`) | ✅ (v1) |
| EPSS 모델 경계 불연속, 데이터 파트너 | 버전 시작일에 점수 이동. 파트너에 VulnCheck KEV 포함, 점수 생성은 Empirical Security, 학습 데이터는 재배포 금지 계약 | ✅ (v1) |
| CVSS v4.0 | 명세 문서 Version 1.2. Version History 표: 2023-11-01 v1.0, 2023-11-09 v1.1, 2024-06-18 v1.2 | ✅ (보강, 원문 HTML 텍스트) |
| CWE | 5.0 / Schema 8.0, 2026-10-28. 병행 릴리스 4.21(같은 날, Schema 7.x용) | ✅ (v1, MITRE 뉴스 원문) |
| CodeQL CLI 약관 | 학술 연구·시연·OSI 쿼리 테스트 허용. Open Source Codebase 분석 허용, 자동화·CI·CD 중 DB 생성은 GitHub.com 호스팅 코드베이스만. 그 밖의 자동화 DB 생성, 비 OSS 사용, 소프트웨어 공유·배포·호스팅 제공 금지. 최신 v2.27.6 | ✅ (v1 재독) |
| github/codeql (쿼리) | MIT | ✅ |
| Semgrep CE / Opengrep 엔진 | LGPL-2.1. v1.187.0 / v2.1.0 | ✅ |
| Semgrep Rules License v1.0 | "only for your own internal business purposes", 배포·서비스 제공 금지, 2024-12-13 갱신 | ✅ (v1, 원문) |
| `opengrep/opengrep-rules` | LGPL-2.1 + Commons Clause v1.0, Licensor Semgrep, Inc. | ✅ (v1, LICENSE 원문) |
| Bandit / SpotBugs / FindSecBugs | Apache-2.0 1.9.4 / LGPL-2.1 4.10.5 / LGPL-3.0 1.14.0 | ✅ |
| Cppcheck / Flawfinder | GPL-3.0 2.22.0(2026-09-19) / GPL-2.0 2.0.20(PyPI 2026-05-17). CWE별 검사 범위는 문서에 목록이 없어 v0.2에 실측 | ✅ / ⚠️(검사 범위) |
| PMD | `LICENSE` 원문: InfoEther BSD 계열(DARPA 지원 고지 조항 포함) + Apache-2.0 본문. 7.30.0(2026-11-27) | ✅ (보강) |
| OSV-Scanner / Trivy / Grype / Syft / pip-audit | Apache-2.0. v2.7.1 / v0.76.2 / v0.122.1 / v1.57.2 / v2.10.1 | ✅ |
| trivy-db / grype-db | Apache-2.0 | ✅ (v1) |
| SCA 도구 오프라인 모드 옵션 | Trivy `--skip-db-update` 등과 `--offline-scan`, Grype `GRYPE_DB_AUTO_UPDATE`/`GRYPE_DB_VALIDATE_AGE`/`grype db import`, OSV-Scanner `--offline`, Dependency-Check `--noupdate`, pip-audit 오프라인 모드 없음(§9.1 표) | ✅ (보강, 공식 문서·소스). 네트워크 차단 컨테이너에서 실제 동작은 v0.3에 검증 |
| Dependency-Check | `dependency-check/DependencyCheck`, Apache-2.0, v13.0.0. 9.0.0+는 NVD API 2.0을 쓰고, API 키는 필수가 아니지만 강하게 권고(키가 없으면 갱신이 매우 느림) | ✅ (보강) |
| Microsoft SARIF SDK | MIT, v5.8.0. `match-results-forward`가 실행 간 결과를 New/Absent/Unchanged로 매칭(`docs/multitool-usage.md`). 매칭 알고리즘 세부는 문서에 없음 | ✅ / 🔶(알고리즘, v0.2 관찰) |
| CycloneDX 명세 | Apache-2.0, 1.7.2 | ✅ |
| OpenVEX spec / CSAF | CC0-1.0 / OASIS IPR(Non-Assertion Mode) | ✅ |
| juice-shop / NodeGoat / DVWA / WebGoat | MIT / Apache-2.0 / GPL-3.0 / **GPL-2.0-or-later**(LICENSE.txt SPDX) | ✅ |
| 선행 연구 5편 | 제목, 저자, 공개일, 초록 요지(§3.4) | ✅ (v1, arXiv API) |
| 선행 연구 본문의 실험 조건·TP 손실 보고 여부 | 5편은 arXiv HTML 본문으로 확인(§3.4). 핵심 수치 2개(2411.03079 Table III, 2506.16899 "80 out of 128")는 원문 텍스트와 다시 대조. LLM4SA(TKDD 2024)는 출판사 PDF 텍스트 추출로 읽음 | ✅ (5편) / 🔶 (LLM4SA) |
| 기타 actionable warning ML 연구의 체계 조사 | 하지 않음 | ⚠️ v0.1 `docs/related-work.md` |
| 도구별 SARIF 출력 여부와 지문·codeFlows 채움 | 기본 브랜치의 SARIF 출력 코드로 확인(§4.3 채움표). SpotBugs·Bandit·Trivy 지문 없음, OSV-Scanner·Grype·Dependency-Check는 `partialFingerprints` 있음, codeFlows·rank는 모두 없음, pip-audit는 SARIF 없음 | ✅ (소스 기준. 고정 버전 실제 출력은 v0.1에 재확인) |
| tree-sitter·scikit-learn 등 라이브러리 라이선스 | tree-sitter·py-tree-sitter·tree-sitter-java/python·polars·duckdb MIT, numpy·scipy·scikit-learn BSD-3-Clause | ✅ (보강) |
| LLM 단가 | `claude-sonnet-5-5` $2/$10, `claude-opus-5-5` $4/$20, Batch 50% 할인(Anthropic pricing). `gpt-6.2-sol` $2/$10, `gpt-6.2-astra` $8/$40, 272K 입력 초과 시 입력 2배·출력 1.5배(OpenAI pricing·모델 페이지). `gemini-4-argon` $2/$10 → 2026-12-01부터 $4/$20, 출력에 thinking 토큰 포함(AI Studio pricing). 모두 $/MTok | ✅ (보강, 조회일 2026-11-29. v0.3에 재조회) |
| LLM 학습 컷오프 | Claude Sonnet/Opus 5.5: reliable knowledge·training data 모두 2026-06(models overview). `gpt-6.2-sol`: 2026-06-01 knowledge cutoff(모델 페이지) | ✅ (보강) |
| Gemini 학습 컷오프 | models 페이지와 `gemini-4-argon` 모델 페이지에 표시 없음 | ⚠️ 공시 없음. §5.5 규칙대로 공개일을 상한으로 쓰고, v0.3 모델 선정 때 다시 확인 |
| LLM 출력 소유·공개 조건 | Anthropic Commercial Terms §B "owns its Outputs", OpenAI Services Agreement §4.1 "owns all Output" + Sharing & Publication Policy(AI 역할 공개), Gemini API Additional Terms "won't claim ownership" | ✅ (보강, 원문 텍스트) |
| OSF 등록 조건 | 약관(2026-11-15 갱신, `CenterForOpenScience/cos.io` TERMS_OF_USE.md)과 도움말: 계정 무료, embargo 최대 4년, 등록은 삭제 불가·철회만 가능(메타데이터 잔존), Projects는 2026-11-16부터 비활성화되고 사전 등록은 Registrations로 | ✅ (보강) |
| (v0.1 구현) OWASP BenchmarkJava 고정 | `master` 커밋 `10dfcc54ad02dcfcb358b0ba4a0fef8c919a6d17`(2026-11-19 커밋), GitHub API `license.spdx_id` GPL-2.0. codeload tar.gz SHA-256 `9bd7f125…7d022f`(2026-11-29 내려받기), `expectedresults-1.2.csv` `1809f6a6…5d78e1`, `testcode/*.java` 2,740개 트리 해시 `5858e02b…b628d4`, `helpers/**/*.java` 21개 트리 해시 `8b273f4d…3406e` | ✅ (v0.1) |
| (v0.1 구현) Benchmark 범주→CWE | CSV 2,740행에서 범주마다 CWE가 하나다: cmdi 78, crypto 327, hash 328, ldapi 90, pathtraver 22, securecookie 614, sqli 89, trustbound 501, weakrand 330, xpathi 643, xss 79 | ✅ (v0.1) |
| (v0.1 구현) SARIF 2.1.0 JSON 스키마 파일 | `errata01/os/schemas/sarif-schema-2.1.0.json`, SHA-256 `c3b4bb2d…a2682e`, `$schema` draft-04 | ✅ (v0.1) |
| (v0.1 구현) SARIF §3.27.10, §3.27.25 원문 | level 의사 코드와 rank 규칙을 원문 HTML에서 다시 읽었다. 의사 코드의 `ELSE` 위치 문제와 해석은 §5.1 | ✅ (v0.1) |
| (v0.1 구현) CWE 4.21 XML | `cwec_v4.21.xml.zip` SHA-256 `5225e2b4…718862`, 압축 해제 XML `3bd5b7f8…6bdeb`, `Version="4.21" Date="2026-10-28"`, 스키마 `cwe_schema_v7.4.xsd` | ✅ (v0.1) |
| (v0.1 구현) Python 의존성 라이선스 | uv.lock 15개 패키지의 설치 메타데이터(`License-Expression`/분류자, colorama는 PyPI JSON): 런타임은 전부 MIT, typing-extensions만 PSF-2.0. 목록은 `NOTICE` | ✅ (v0.1) |
| (v0.1 구현) GitHub Actions 고정 | `actions/checkout` v7.0.1 = `3d3c42e5…`, `astral-sh/setup-uv` v10.4.0 = `1db35dd8…`(GitHub API 태그 참조) | ✅ (v0.1) |
| (v0.2 구현) Semgrep CE 이미지 | `semgrep/semgrep:1.186.0@sha256:6e1b0434…c8f1`(Docker Hub 태그 API, 2026-11-30). 엔진 LICENSE LGPL-2.1(원문 첫 줄) | ✅ (v0.2) |
| (v0.2 구현) CodeQL 번들 2.27.6 | linux-arm64 SHA-256 `b582b902…f80a581`(내려받은 파일 = 릴리스 `.checksum.txt`). linux64 `89824352…63745d`는 체크섬 파일만 확인, 실행 안 함 ⚠️. 번들 `LICENSE.md` 원문(GitHub CodeQL Terms and Conditions)을 2026-11-30에 읽음 | ✅ (v0.2) |
| (v0.2 구현) Maven·Debian 이미지 | `maven:3.9-eclipse-temurin-17@sha256:1a352420…8584`(Maven 3.9.16, Temurin 17.0.20.1), `debian:bookworm-slim@sha256:e67eeead…ce0e`(초기 시험에만 사용) | ✅ (v0.2) |
| (v0.2 구현) Semgrep 자리표시 지문 | 로그인 없이 실행한 Semgrep CE 1.186.0의 SARIF 결과 1,964건 모두 `fingerprints = {"matchBasedId/v1": "requires login"}` | ✅ (v0.2) |
| (v0.2 구현) CodeQL `primaryLocationLineHash` | 같은 줄 내용이면 다른 파일에서도 같은 값이 나와, 경로 없이 비교하면 106개 클러스터가 TP를 가렸다(BenchmarkJava 구성적 세트) | ✅ (v0.2) |
| (v0.2 구현) gitleaks 오탐 | 커밋 `f2bd3d3`의 JSON 잠금 파일(산출물 경로 → SHA-256)에서 gitleaks 8.30.1 `generic-api-key`가 89건을 냈다(이름에 "api"가 든 산출물). 89건 모두 64자리 16진수 체크섬임을 확인하고, 그 지문만 `.gitleaksignore`에 적었다. 잠금 파일은 `sha256sum` 형식으로 바꿨다(이 형식은 탐지되지 않고, 심어 둔 토큰은 여전히 탐지됨). 경로 기반 allowlist는 실제 토큰까지 숨겨서 쓰지 않았다 | ✅ (v0.2) |
| 효과 크기·검정력 기반 표본 수 | 쌍체 차이의 분산이 필요하다. 이 값은 dev 데이터로 실제 실행해야 나오므로 웹 출처로는 확인할 수 없다 | ⚠️ → v0.1 사전 등록 전(dev 실행 후) |
| Benchmark 정답 CSV 유래 레이블 배포, GPL 코드 위치 정보 배포 | 법적 해석 필요. 라이선스 원문은 확인했지만 "파생 레이블·위치 정보가 저작물의 일부인가"는 웹 사실 확인으로 정할 수 없다 | ⚖️ → 정답 파일 공개 결정 전(v0.2, §15-6) |
| CodeQL을 로컬 사본·Juliet에 자동 실행하는 것이 학술 연구 조항에 드는지, CodeQL 결과 공개 | 법적 해석 필요. 약관 원문은 확인했지만 "학술 연구"의 범위는 약관에 정의가 없다 | ⚖️ → 공개 층 편입 재검토 전(v0.6, §15-2) |
| Semgrep 규칙의 공개 연구 사용, Opengrep 규칙(Commons Clause) 결과 공개 | 법적 해석 필요. "internal business purposes"와 "Sell"의 범위는 원문만으로 판단할 수 없다 | ⚖️ → 로컬 층 결과 공개를 검토하기 전(v0.6) |

## 15. 열린 질문

1. 공개 층 SAST 도구가 언어마다 1개뿐일 때 도구 간 dedup(T1a)을 어떻게 확증 판정할 것인가? Cppcheck, Flawfinder, PMD(BSD 계열 ✅, 보안 규칙 수는 v0.2에 확인) 외에 OSI 라이선스이면서 규칙이 내장된 보안 SAST 도구가 더 있는가?
2. CodeQL "학술 연구" 조항의 적용 범위에 대한 법률 검토를 어떻게 받을 것인가(OSS 법률 지원 단체 등)?
3. `review` 출력을 이진 채점에서 `keep`으로 보는 것이 적절한가? Triage Cost의 λ 기본값은?
4. CWE 고정 버전: 4.21인가, 5.0인가? → v0.1은 4.21로 고정했다(§5.4). 5.0 전환은 파서 확인 후 결정한다.
5. SCA 도달 가능성 정답을 공개적으로 만들 현실적인 방법이 있는가?
6. 정답 파일(위치 + 레이블)을 공개할 것인가, 로컬 생성만 지원할 것인가?
7. 모델 학습 컷오프를 공시하지 않는 모델을 평가 대상에 넣을 것인가?
