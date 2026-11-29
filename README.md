# appsec-triage-bench

> **상태: 설계 단계 (코드 없음).** 설계는 [DESIGN.md](DESIGN.md)에 있다. 독립 설계 검토를 반영했다(검토 기록은 저장소 밖에 별도 보관). 아래 사용법은 계획이며 아직 동작하지 않는다.

SAST와 SCA 결과의 **중복 제거, 우선순위, 오탐 판정** 방법을 공개 OSS와 공개 데이터셋으로 비교하는 재현 가능한 벤치마크.

- 입력: SARIF 2.1.0 (SAST), OSV ID 체계 기반 SCA 결과
- 비교 대상: 규칙·통계 기반 트리아지 vs LLM 기반 트리아지(여러 방식)
- 원칙: 결정론적 채점, 버전과 시드 고정, 공개 데이터만, 오탐 감소와 **진짜 취약점 손실(TP Loss)**을 항상 함께 보고, 가설은 test 세트를 열기 전에 사전 등록

## 무엇을 측정하나

| 과제 | 질문 | 대표 지표 |
|---|---|---|
| 중복 제거 | 도구 간·개정본 간·ID 간(CVE/GHSA) 같은 문제를 올바르게 묶는가? 다른 문제를 잘못 합쳐 취약점을 숨기지는 않는가? | B³ F1, Over-merge Rate, Tracking Accuracy, Fingerprint Stability |
| 오탐 판정 | 결과별 TP/FP 판정이 정확한가? FP를 줄이면서 TP를 얼마나 잃는가? | Youden J, TP Loss Rate, FP Reduction Rate, ECE |
| 우선순위 | 진짜(또는 실제 악용된) 취약점이 목록 앞에 오는가? | nDCG@k, AP, Effort@Recall80 |
| 강건성·오염 | 정답 단서를 지우고 코드를 변형해도, 모델 학습 컷오프 이후 공개된 취약점에서도 성능이 유지되는가? | ΔJ(원본 → 섭동, pre → post-cutoff), 암기 탐침 적중률 |
| 운영 | 비용, 지연, 재현성은? | Cost/1k findings, Latency p95, Run-to-run Agreement |

지표 정의(수식 포함)는 [DESIGN.md §6](DESIGN.md#6-평가-지표-정의), 가설과 판정 규칙은 [§2.1](DESIGN.md#21-가설과-사전-등록).

## 데이터와 도구 (계획)

- SAST 정답: OWASP Benchmark (Java 1.2, Python 0.1), NIST SARD Juliet 1.3 (C/C++ #112, Java #111), CVEfixes와 모델 컷오프 이후 공개된 GHSA 수정 커밋(약한 정답)
- SCA 정답: GitHub Advisory Database(OSV 형식), OSV 버전 범위 재평가, CISA KEV(우선순위 대리 지표, 전향적 평가)
- 분석 도구는 두 층으로 나눈다.
  - **공개 층**(결과 공개): SpotBugs + Find Security Bugs, Bandit, OSV-Scanner, Trivy, Grype, OWASP Dependency-Check. SCA 도구는 고정 DB 스냅샷으로 오프라인 스캔한다. pip-audit는 오프라인 모드가 없어 탐색적 결과로만 쓴다.
  - **로컬 층**(사용자가 직접 받아 자기 환경에서만 실행, 결과 비공개): CodeQL CLI(GitHub CodeQL 약관), Opengrep 규칙(LGPL-2.1 + Commons Clause)
  - Semgrep 레지스트리 규칙은 "내부 업무 목적"으로만 쓸 수 있어 v0.x에서 쓰지 않는다.

대상 코드, 외부 데이터, 분석 도구, 도구가 든 컨테이너 이미지는 **저장소에 포함하지 않고 배포하지도 않는다.** 대상과 데이터는 고정된 커밋 SHA와 SHA-256으로 사용자 환경에 내려받고, 도구 이미지는 제공된 Dockerfile로 사용자가 빌드한다. 공개하는 SARIF에서는 코드 조각을 지운다. 라이선스·약관과 확인 상태는 [DESIGN.md §4](DESIGN.md#4-데이터셋-대상과-라이선스), [§14](DESIGN.md#14-사실-확인-로그)를 참조한다.

## 사용법 (계획, 미구현)

```bash
uv sync
atb fetch    specs/datasets/owasp-benchmark-java.yaml   # 고정 SHA로 내려받고 검증
atb sanitize --dataset owasp-benchmark-java             # 정답 단서 제거(라인 보존), 섭동 생성
atb build    --dataset owasp-benchmark-java             # 바이트코드가 필요한 도구용
atb scan     --tools spotbugs-fsb                       # 사용자가 빌드한 도구 컨테이너로 스캔 → SARIF
atb run      experiments/v0.1-fp-rule.yaml              # 정규화 → 트리아지 → 채점 → 보고서
```

모든 실행은 `results/<run_id>/manifest.json`에 데이터, 도구, 취약점 DB 스냅샷, 모델, 프롬프트, 시드 고정값을 남긴다.

## 비용 (추정치)

v0.3 LLM 실험의 API 비용을 추정했다. 상용 모델 3개를 썼을 때 표준 가격으로 약 **$700~$950**, Batch 가격으로 약 $350~$470이다. 계산식은 호출당 토큰 가정 × 호출 수 × 2026-11-29 공식 단가다. 토큰 수는 측정값이 아니라 가정이므로, v0.1 파일럿에서 측정한 뒤 갱신한다. 가정, 모델, 민감도는 [DESIGN.md §7.3](DESIGN.md#73-실험-매트릭스와-비용-추정)에 있다.

## 로드맵 요약

| 버전 | 내용 |
|---|---|
| v0.1 | OWASP Benchmark Java, 단서 정제와 그룹 분할, 오탐 판정 규칙·통계 기준선, 결정론적 채점기 |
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
- 고정 커밋에서 알려지지 않은 취약점을 우연히 발견하면 해당 프로젝트의 보안 정책에 따라 비공개로 보고하고, 수정 전까지 결과에서 뺀다.
- 사용 제한이 있는 도구와 규칙은 로컬 층으로 분리하고, 사용자가 각자 약관에 동의하게 한다.

자세한 내용은 [DESIGN.md §11](DESIGN.md#11-윤리와-안전).

## 기여

아직 코드가 없다. 설계에 대한 의견은 이슈로 환영한다(저장소 공개 후). 기여자는 공개 자료만 사용한다는 클린룸 원칙([DESIGN.md §3.3](DESIGN.md#33-클린룸-원칙))에 동의해야 한다. v0.4에서 독립 주석자를 공개 모집할 예정이다.

## 라이선스

이 저장소의 코드와 문서는 [MIT License](LICENSE)를 따른다. 외부 데이터셋, 규칙, 도구는 각자의 라이선스와 약관을 따르며 이 저장소에 포함되지 않는다.
