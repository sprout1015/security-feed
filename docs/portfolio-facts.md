# 포트폴리오용 사실 확인 (security-feed)

포트폴리오에 쓰는 값과 그 근거를 모은 문서입니다. 근거는 이 공개 저장소의 파일·커밋·Actions 실행 기록으로만 적었습니다. 공개 저장소에서 확인할 수 없는 값은 "근거 없음"으로 표시했습니다.

작성 기준일: 2026-12-03 (5절 구성은 2026-12-09, 6절은 2026-12-21·12-22 갱신)

- 저장소: https://github.com/sprout1015/security-feed
- 커밋 링크 형식: `https://github.com/sprout1015/security-feed/commit/<해시>`
- 감시 대상 공개 저장소: https://github.com/Alpha-Match/Alpha-Match

---

## 1. README 첫 줄 표현

### 확인 결과

- README 3행은 "사내 보안 경고 데일리 루틴의 수집 저장소입니다"로 시작합니다. 실제로는 회사 업무가 아니라 개인 계정(sprout1015)에서 운영하는 개인 프로젝트입니다. 감시 대상도 회사 서비스가 아니라 [config/projects.json](../config/projects.json)에 등록한 공개 저장소(현재 Alpha-Match)입니다. "사내"는 맥락과 맞지 않습니다.
- 같은 문장의 시각도 지금 구성과 다릅니다.
  - "GitHub Actions가 매일 06:30(KST)에": 지금 예약은 01:13·02:43·04:17·05:37 KST 네 번이고([collect.yml](../.github/workflows/collect.yml) 8~11행), 05:47에 수집 시작 신호도 보냅니다. 06:30 예약(`cron: "30 21 * * *"`)은 커밋 [3c81cc7](https://github.com/sprout1015/security-feed/commit/3c81cc7563f70005f1147f990da5ea5d24a2c630)에서 바뀌었습니다.
  - "06:50에 Claude 루틴이": 12-03부터 06:50 Sonnet(기본), Opus 담당일만 07:20 Opus(상향)로 나뉘었습니다([ROUTINE_PROMPT.md](../ROUTINE_PROMPT.md) "담당 모델 분기" 절).

### 고칠 문구 제안 (아직 적용하지 않음)

```diff
-사내 보안 경고 데일리 루틴의 **수집 저장소**입니다. GitHub Actions가 매일 06:30(KST)에 공식 보안 정보를 받아 여기에 쌓고, 06:50에 Claude 루틴이 이 저장소만 읽어 판단한 뒤 Notion에 보고합니다. 루틴은 웹에 직접 접속하지 않습니다.
+개인 프로젝트로 운영하는 **보안 경고 데일리 루틴**의 수집 저장소입니다. 감시 대상은 `config/projects.json`에 등록한 공개 저장소(현재 Alpha-Match)입니다. GitHub Actions가 매일 새벽 공식 보안 정보를 받아 여기에 쌓고, 06:50(KST)부터 Claude 루틴이 이 저장소만 읽어 판단한 뒤 Notion에 보고합니다. 루틴은 웹에 직접 접속하지 않습니다.
```

참고로 "사내"라는 표현은 [ROUTINE_PROMPT.md](../ROUTINE_PROMPT.md)(1행, 레벨 규칙의 "사내 버전" 등)에도 있었습니다. 지시문은 루틴 동작에 영향을 주므로 나눠 쓰기 시험이 끝난 2026-12-09에 따로 고쳤습니다([routine-changelog.md](routine-changelog.md) 2026-12-09). Notion 칸 이름인 "사내 영향"은 기록 호환을 위해 그대로 둡니다.

README에는 첫 줄 말고도 지금 구성과 다른 부분이 있습니다(이번 범위 밖, 참고용).
- "공개 저장소 주의사항": "비공개 서비스의 lock 파일은 넣지 않습니다"는 맞습니다. 다만 "실제 라이브러리 대조는 각 서비스의 비공개 저장소 CI에서" 하는 방식은 지금은 쓰지 않습니다. 실제로는 수집기가 공개 저장소를 직접 가져와 대조합니다(같은 README의 "내 프로젝트 감시" 절).
- 나눠 쓰기(담당 모델 분기)는 README에 아직 없습니다.

---

## 4. 수치 근거

### 4-1. 루틴 실행 시간 "3분 30초 → 2분 29초"

**근거 없음.** 공개 저장소(커밋, 문서, Actions 기록)에서 이 두 값이나 비교한 실행이 무엇인지 찾지 못했습니다. 루틴은 GitHub Actions가 아니라 Claude 예약 작업으로 돌기 때문에 실행 시간은 Actions 기록에 남지 않습니다. 예약 작업의 실행 기록은 비공개이고 마지막 실행만 보관돼서, 지금 두 실행을 다시 특정할 수도 없습니다.

공개 저장소에 근거가 있는 것은 토큰 절약 변경 자체입니다(시간 값은 없음).
- 커밋 [0d4ca2b](https://github.com/sprout1015/security-feed/commit/0d4ca2b75b668f6840aef74ee2811efee7f8ae7e): 어제 대비 변경분만 판단, 조용한 날 단축, Notion 읽기·쓰기 묶음
- 커밋 [052151c](https://github.com/sprout1015/security-feed/commit/052151c277fed3c58d45a12538f2b939f33f43f8): 형식만 바뀐 소스 제외, CVE 공식 레코드 요약 사전 수집

실행 시간을 쓰려면 [model-comparison.md](model-comparison.md)의 1단계 측정값(11-26~12-02, Opus 112~187초, Sonnet 56~122초)을 쓰는 방법이 있습니다. 다만 이 값의 원본(예약 작업 실행 기록, Notion 채점 표)도 비공개입니다.

### 4-2. Alpha-Match 취약 패키지 수

두 값 모두 재현 가능한 실행 기록이 있고, **측정 대상 커밋이 달라서** 숫자가 다릅니다.

| 값 | 대상 커밋 | 실행 | 측정일(UTC) | 대상 lock |
|---|---|---|---|---|
| 취약 패키지 92 · 권고 366 · CVSS 7.0+ 68 · KEV starlette(CVE-2026-48710) | [05cedc7](https://github.com/Alpha-Match/Alpha-Match/commit/05cedc7ac1640a1d19ec88da93a0b0eb8d3965d4) (2026-01-16 병합, 보안 작업 시작 전) | [verify-branch #8](https://github.com/sprout1015/security-feed/actions/runs/45793465507) | 2026-11-26 | Gradle 2개(init 스크립트로 생성) + Demo-Python/requirements.txt + Frontend/Front-Server/package-lock.json |
| 취약 패키지 82 · 권고 293 · CVSS 7.0+ 60 · KEV starlette | main = [59ffc51](https://github.com/Alpha-Match/Alpha-Match/commit/59ffc51c04a88dd0eb2d000f48c4b742852742f0) (PR #10 반영 후, PR #11 전) | [verify-branch #2](https://github.com/sprout1015/security-feed/actions/runs/45390870895) | 2026-11-24 | 같음 |
| 0 · 0 · 0 · KEV 없음 | PR #11 브랜치 [5fd579d](https://github.com/Alpha-Match/Alpha-Match/commit/5fd579d04592add5f24153c88fdb469d11484ebf) | [verify-branch #4](https://github.com/sprout1015/security-feed/actions/runs/45391491139) | 2026-11-24 | 같음 |
| 0 · 0 · 0 · KEV 없음 | main (PR #11 병합 후 [5f73a69](https://github.com/Alpha-Match/Alpha-Match/commit/5f73a698f2ca220982aae1b9b389f8ef3d2058e1)) | [verify-branch #6](https://github.com/sprout1015/security-feed/actions/runs/45532565431) | 2026-11-25 | 같음 |
| **취약 패키지 93 · 권고 368 · CVSS 7.0+ 69 · KEV starlette(CVE-2026-48710)** | [05cedc7](https://github.com/Alpha-Match/Alpha-Match/commit/05cedc7ac1640a1d19ec88da93a0b0eb8d3965d4) (보안 작업 시작 전) | [verify-branch #10](https://github.com/sprout1015/security-feed/actions/runs/47050203650) | **2026-12-03 (재측정)** | 같음 |
| **0 · 0 · 0 · KEV 없음** | main = [cbb1501](https://github.com/Alpha-Match/Alpha-Match/commit/cbb15012310f21bb78f6191dd18c6104b4a42e0a) (PR #12 병합 후) | [verify-branch #11](https://github.com/sprout1015/security-feed/actions/runs/47050225420) | **2026-12-03 (재측정)** | 같음 |

대상 커밋 확인 방법: #8·#10은 커밋 해시를 입력값으로 받아 로그에 "HEAD is now at 05cedc7"이 남아 있습니다. #2·#4·#6은 브랜치 이름(main, fix/dependency-security-upgrade)으로 실행해서, 로그에 Alpha-Match 쪽 커밋 해시가 없습니다. 위 커밋은 실행 시각과 커밋·병합 시각으로 맞춘 것입니다. #2(12:09Z)는 59ffc51(11:11Z)과 PR #11 병합(12:17Z) 사이이고, #4(12:13:50Z)는 5fd579d 커밋(12:13:46Z) 직후입니다. #6(11-25)은 5f73a69 이후 다음 커밋(12-02) 전입니다. #11(12-03 06:27Z)은 main으로 실행했고, 실행 직전 GitHub API로 확인한 main 최신 커밋이 cbb1501(12-02 병합, 이후 커밋 없음)입니다. PR #11 본문에도 "main (59ffc51)"이 적혀 있습니다.

- **82 → 0**: [Alpha-Match PR #11](https://github.com/Alpha-Match/Alpha-Match/pull/11) 본문의 "변경 전후 비교" 표입니다. PR #11(의존성 업그레이드) 하나의 효과이며, 기준점은 이미 PR #10(DB 비밀번호 환경변수화, Next.js 16.4.6)이 들어간 main입니다.
- **92 → 0**: 보안 작업 전 상태(05cedc7)부터 PR #10·#11을 모두 반영한 상태까지의 효과입니다.

**같은 날 재측정 결과 (2026-12-03, #10·#11)**: 보안 작업 전 05cedc7은 **93개**, 현재 main은 **0개**입니다. 입력(Gradle 2개 + lock 2개)은 #8과 같습니다.
- 11-26의 92와 1개 차이 나는 것은 같은 커밋을 다른 날 쟀기 때문입니다. #10 결과에는 11-26 이후 공개된 cross-spawn 7.0.6 권고(CVSS 9.2, CVE-2026-137199)가 들어 있습니다(#8에는 없음). 권고 366 → 368, CVSS 7.0+ 68 → 69도 같은 이유로 보입니다.
- 포트폴리오에는 같은 날 측정한 **93 → 0 (2026-12-03 측정)**을 쓰는 것이 가장 재현성이 높습니다. 92 → 0을 쓰려면 "92(11-26 측정) → 0(11-25 측정)"처럼 측정일을 따로 적어야 합니다.

**주의할 점**
1. osv 권고 DB는 날마다 늘어서, 같은 커밋도 측정일에 따라 숫자가 달라집니다. 숫자 옆에 측정일을 꼭 적어야 합니다.
2. "0"은 그 시점 기준입니다. 2026-12-02 수집에서 cross-spawn 7.0.6의 새 권고(CVE-2026-137199)가 잡혔고([runs/2026-12-02/digest.md](../runs/2026-12-02/digest.md) 4절), 같은 날 [Alpha-Match PR #12](https://github.com/Alpha-Match/Alpha-Match/pull/12)로 해소했습니다. 검증 실행은 [verify-branch #9](https://github.com/sprout1015/security-feed/actions/runs/46821659959)에서 0개였습니다. 포트폴리오에 "0"을 쓰면 측정일을 함께 적어야 맞습니다.

PR #11 본문과 인수인계 요약에는 82로 적혀 있습니다. 포트폴리오에서 93(또는 92)을 쓰면 "기준점: 보안 작업 전 커밋 05cedc7"이라고 밝혀 두는 편이 검토자가 PR #11의 82와 헷갈리지 않습니다.

### 4-3. 장애 대응 3건

**(1) GitHub 예약 실행 4~8시간 지연**

| 근거 | 내용 |
|---|---|
| Actions 실행 기록 | 원래 예약 `30 21 * * *`(06:30 KST)의 실제 시작: [#2](https://github.com/sprout1015/security-feed/actions/runs/44856847908) 11-21 02:36Z(+5시간 6분), [#3](https://github.com/sprout1015/security-feed/actions/runs/44971532092) 11-22 01:27Z(+3시간 57분), [#4](https://github.com/sprout1015/security-feed/actions/runs/45096935126) 11-23 01:51Z(+4시간 21분), [#5](https://github.com/sprout1015/security-feed/actions/runs/45333001942) 11-24 05:23Z(+7시간 53분). 11-25 06:30 KST 예약분은 실행 기록이 없습니다. |
| 커밋 | [3c81cc7](https://github.com/sprout1015/security-feed/commit/3c81cc7563f70005f1147f990da5ea5d24a2c630) "수집 예약 실행 지연·누락 대응 — 새벽 4회 예약 + 오늘 결과 있으면 건너뜀" (본문: "4~8시간 늦게 시작되고(11/21~24)") |
| 후속 커밋 | [7340004](https://github.com/sprout1015/security-feed/commit/7340004ef072a2f7cecc15a423559021c6d3b106)(11-26 새벽 4회도 미실행 → 루틴이 직접 시작), [59d82b2](https://github.com/sprout1015/security-feed/commit/59d82b20601ae5c934719eb9ace13083e054ea57)(repository_dispatch collect 신호로 변경) |
| changelog | [routine-changelog.md](routine-changelog.md) 2026-11-26 "오늘 폴더가 없으면 루틴이 수집 워크플로를 직접 시작", 2026-11-27 "수집 시작을 repository_dispatch(collect)로 변경 + Claude 예약 작업 05:47 수집 신호" |
| 워크플로 주석 | [collect.yml](../.github/workflows/collect.yml) 6행 "실측: 예약 실행이 약 8시간 늦게 돈다" |

정확히 쓰면 **3시간 57분 ~ 7시간 53분 지연(11-21~24, 4회)**입니다. 이후에도 지연은 계속됐습니다. 예를 들어 11-28 수집분부터는 05:47 신호 실행([#27](https://github.com/sprout1015/security-feed/actions/runs/46066047129) 등)이 먼저 수집했습니다.

**(2) 예약 작업 403**

일부만 근거가 있습니다.
- **근거 있음**: 11-27에 루틴이 수집 워크플로를 `workflow_dispatch`로 시작하려다 권한 거부된 건입니다. 커밋 [59d82b2](https://github.com/sprout1015/security-feed/commit/59d82b20601ae5c934719eb9ace13083e054ea57) 본문 "루틴 토큰은 workflow_dispatch 권한 없음", [collect.yml](../.github/workflows/collect.yml) 14행 주석, [routine-changelog.md](routine-changelog.md) 2026-11-27 "루틴의 workflow_dispatch 권한 거부"가 있습니다. 다만 공개 기록에는 응답 코드가 "403"이라고 적혀 있지 않습니다.
- **근거 없음**: 11-25 아침 루틴의 디스코드 알림 신호(repository_dispatch)가 403으로 실패하고 예약 작업을 다시 만든 건입니다. 403 응답은 예약 작업 실행 로그(비공개)에만 있었습니다. 공개 저장소에는 11-25 아침에 notify-discord 실행이 없다는 간접 흔적만 있습니다(notify-discord 실행 목록: 11-25 00:49Z 다음이 11-25 22:21Z).

**(3) 비인증 API 호출 제한**

| 근거 | 내용 |
|---|---|
| 커밋 | [e9ba072](https://github.com/sprout1015/security-feed/commit/e9ba072700c8dbe15bd5339765ec50b8ea25419d) "프로젝트 공개 여부 확인에 GITHUB_TOKEN 사용·재시도 (11/25 비인증 호출 제한으로 라이브러리 대조 누락)" |
| 수집 결과 | 커밋 [2a3f409](https://github.com/sprout1015/security-feed/commit/2a3f409dcf0f6be6c12c9acf5c09d1130da349b3)의 `runs/2026-11-25/projects.json`에서 alpha-match `status: error`, `reason: 공개 여부 확인 실패`. 수정 후 재수집 [d1f7309](https://github.com/sprout1015/security-feed/commit/d1f730950a978c7d61202d39793011b0c48170d5)에서 `status: ok` |
| changelog | 항목 없음(changelog는 11-26부터 기록) |

실패 원인이 "호출 제한(rate limit)"이었다는 것은 커밋 메시지에만 있습니다. 수집 결과 파일에는 "공개 여부 확인 실패"까지만 남아 있습니다.

---

## 5. 구조도용 사실 (2026-12-03 기준)

### 지금 실제로 돌고 있는 구성

| 순서 | 단계 | 실행 주체 | 시각(KST) | 들어오는 것 → 나가는 것 | 비밀값 위치 | 근거 |
|---|---|---|---|---|---|---|
| 0 | 수집 시작 신호 | Claude 예약 작업 | 05:47 | 없음 → `repository_dispatch`(collect) **신호만** | 신호용 GitHub 인증은 Claude 쪽 연결(저장소 밖) | [collect.yml](../.github/workflows/collect.yml) 13~14행. 예약 작업 설정은 비공개 |
| 1 | 수집 | GitHub Actions `collect-security-feed` | 예약 01:13·02:43·04:17·05:37(실제로는 지연) + 05:47 신호 + 수동. 하루 첫 실행만 수집하고 나머지는 건너뜀 | 공식 소스 32개 원문·CISA KEV·CVE.org·EPSS·Alpha-Match 공개 저장소 → `state/latest/`(원문), `runs/<날짜>/`(diffs, digest.md, status.json, kev·cve·library 결과, dependency_index.json) 커밋 | `GITHUB_TOKEN`(Actions 기본 토큰, 권한 `contents: write`) | [collect.yml](../.github/workflows/collect.yml), [collector/](../collector) |
| 1-a | 담당 모델 결정 | 수집기 코드(1단계 안) | 수집과 같음 | 그날 자료 → `status.json` `today.escalate`·`model`·`escalate_reasons` | 없음 | [collector/escalate.py](../collector/escalate.py), [config/escalation.json](../config/escalation.json), 커밋 [6d74738](https://github.com/sprout1015/security-feed/commit/6d74738eba7c58674077917292e5686b262a7287) |
| 2 | 기본 루틴 | Claude 예약 작업 (Sonnet) | 06:50 | 공개 저장소의 `ROUTINE_PROMPT.md`·digest·status·diff(raw.githubusercontent.com로 읽기만) + Notion 인벤토리·보고 이력 → `escalate=false`면 Notion 일일 보고서·보고 이력 작성 후 `repository_dispatch`(report-ready). `true`면 아무것도 쓰지 않고 종료 | Notion 연결은 Claude 쪽 커넥터(저장소 밖) | [ROUTINE_PROMPT.md](../ROUTINE_PROMPT.md) "담당 모델 분기" 절. 예약 작업 설정은 비공개 |
| 3 | 상향 루틴 | Claude 예약 작업 (Opus) | 07:20 | 같은 입력 → `escalate=true`이거나 그날 보고서가 없거나 실패 행이면 보고서 작성·신호. 아니면 바로 종료 | 같음 | 같음 |
| 4 | 디스코드 알림 | GitHub Actions `notify-discord` | 보고서 작성 직후 | `repository_dispatch` client_payload(날짜·판정·건수·한 줄 요약·할 일·Notion 보고서 링크) → 디스코드 봇 메시지 | `DISCORD_BOT_TOKEN`, `DISCORD_CHANNEL_ID`(저장소 Secrets) | [notify-discord.yml](../.github/workflows/notify-discord.yml) 35~37행 |

### 품질 점검 구성 (2026-12-10~)

| 단계 | 실행 주체 | 시각(KST) | 하는 일 | 근거 |
|---|---|---|---|---|
| 주간 채점 | Claude 예약 작업 (Opus) | 매주 월 08:03 | 그날 수집 자료를 정답 근거로 정식 보고서를 채점하고, 담당 모델 결정이 맞았는지 기록 | [model-comparison.md](model-comparison.md). 예약 작업 설정은 비공개 |

시험 기간(12-03~12-09)에는 07:34 Sonnet 그림자와 08:03 매일 채점이 돌았고, 12-09에 그림자는 끄고 채점은 주 1회로 줄였습니다.

### 실행과 무관한 수동 도구

| 도구 | 실행 주체 | 용도 | 근거 |
|---|---|---|---|
| `verify-branch` | GitHub Actions(수동) | 임의 저장소·브랜치의 Gradle 빌드와 osv-scanner 대조(조치 PR 검증용) | [verify-branch.yml](../.github/workflows/verify-branch.yml) |

### 계획 중(아직 돌지 않음)

- 비공개 저장소(endfield-attendance-android, RAGDeck) 감시: `config/projects.json`에 `enabled: false`로 등록만 돼 있습니다. 공개 전환 뒤 켭니다.

### 비밀값·접근 정리

- 저장소 Secrets: `DISCORD_BOT_TOKEN`, `DISCORD_CHANNEL_ID`(notify-discord만 사용). 로그에는 값을 출력하지 않고 길이·형식만 진단합니다.
- Actions 기본 토큰 `GITHUB_TOKEN`: collect(`contents: write`, 결과 커밋), notify-discord·verify-branch(`contents: read`).
- Notion 접근과 `repository_dispatch` 호출 인증은 Claude 예약 작업 쪽 연결에 있고, 저장소에는 없습니다.
- 공개 저장소에 들어가는 것: 공식 소스 원문, 수집 결과, 공개 저장소(Alpha-Match)의 의존성 목록·취약점 대조 결과. 비공개 저장소의 lock 파일·버전은 넣지 않습니다(수집기가 공개 여부를 매번 확인).
- 디스코드 메시지에는 Notion 보고서 링크가 들어갑니다(링크는 비공개 페이지라 권한 없는 사람은 열 수 없음).

---

## 6. 운영 검증 값 (기준일 2026-12-21)

자세한 표와 정의는 [model-comparison.md](model-comparison.md) "3단계: 운영"과 "용어" 절에 있습니다.

| 값 | 공개 확인 가능 | 포트폴리오 표기 |
|---|---|---|
| 운영 12일(12-10~12-21) 보고·알림 12/12 | 예: notify-discord 실행 기록 | 그대로 |
| 담당 모델 Opus 7일 · Sonnet 5일 | 예: `status.json`, `scripts/backtest_escalate.py` | 그대로 |
| 나눠 쓰기 시험 7일 결과(판정 일치 7/7, 놓침·오탐 0, 분기 누락 0) | 예: grading-records.csv | 그대로 |
| 운영 중 주간 채점 2회(판정 일치 2/2, 놓침·오탐 0) | 예: grading-records.csv | 그대로 |
| 실행 지표(실행 시간·도구 호출·받은 자료) 12일치 | 예: daily-reports.csv | 그대로, 실행 시간은 범위만 |
| 지시문 보완 1~8 등 changelog 17건 | 예: routine-changelog.md | 그대로 |
| 토큰·비용 | — | "미측정" |

### 쓰지 않을 표현 (근거 없음 또는 오해 소지)

- "루틴 실행 시간 3분 30초 → 2분 29초": 근거 없음(4-1).
- "사내": 개인 프로젝트(1절).
- "403": 공개 기록에 응답 코드 없음. "권한 거부"로 표기(4-3).
- "운영 기간 전체 놓침 0" 또는 정확도 %: 운영 중 채점은 2일뿐이라 12일 전체로 일반화할 수 없음. "주간 채점 2회 모두 일치"로 표기.
- "Opus 비율 2/7"을 현재 운영값으로 쓰기: 시험 기간 보정 후 대입값임. 운영 12일 실제값은 7/12.
- 실행 시간의 정확한 초 단위 개선 폭: 측정 시작점 문제가 지적돼 범위만 사용.
- 토큰·비용 절감 수치: 미측정.
- Node.js 24.24.0 배포 완료: 저장소에 `engines`·`.nvmrc`로 고정했을 뿐 배포 서버 런타임 업그레이드는 확인되지 않음(인벤토리는 24.11, 2026-12-10 확인).
- Notion 링크, 토큰, 연락처, 비공개 저장소(RAGDeck·안드로이드) 정보.
