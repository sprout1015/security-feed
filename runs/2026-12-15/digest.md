# 보안 수집 요약 — 2026-12-15

수집 시각: 2026-12-15T05:50+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 3개 · 새 KEV 0건 · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Sonnet (Opus가 필요한 새 항목 없음)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 3 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 2줄 / 삭제 2줄 · diff: `runs/2026-12-15/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| MEDIUM | </security/cve-2026-59351> CVE-2026-59351 | Spring Web Services | November 19, 2026 | 5 versions
| MEDIUM | </security/cve-2026-59364> CVE-2026-59364 | Spring Integration | November 19, 2026 | 7 versions
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-15/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-14.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 642줄 / 삭제 2497줄 · diff: `runs/2026-12-15/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: CVE-2026-113799, CVE-2026-150127, CVE-2026-35374, GHSA-26w4-8w32-4x3v, GHSA-9g5v-63jp-xm85, GHSA-fjjq-8hw5-cf9f, GHSA-q4jv-mw9p-7hvp, RUSTSEC-2026-0673, RUSTSEC-2026-0674, RUSTSEC-2026-0675, RUSTSEC-2026-0676

```text
<updated>2026-12-14T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0673: Vulnerability in slack-morphism</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0673.html</id>
<updated>2026-12-14T12:00:00+00:00</updated>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0673.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0673: Vulnerability in slack-morphism"/>
<published>2026-12-14T12:00:00+00:00</published>
<summary xml:lang="en">Signature verification errors disclose the valid request HMAC</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/slack-morphism/RUSTSEC-2026-0673.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/slack-morphism/RUSTSEC-2026-0673.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0673">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0673
</h1>
<span class="subtitle">
<p>Signature verification errors disclose the valid request HMAC</p>
</span>
</header>
<dl>
<dt id="reported">Reported</dt>
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-113799** MEDIUM 5.3 · Slack Morphism verifier errors disclose valid HMACs in the logs · 영향: abdolence/slack-morphism-rust: >= 1.0.0, < 2.28.0
- **CVE-2026-150127** HIGH 8.7 · Resource exhaustion via crafted QUIC frames in s2n-quic · 영향: AWS/s2n-quic: <1.93.0
- **CVE-2026-35374** MEDIUM 6.3 · uutils coreutils split Arbitrary File Truncation via Time-of-Check to Time-of-Use (TOCTOU) Race Condition · 영향: Uutils/coreutils: 전 버전(기본값 affected)

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Django Security Archive, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.11 · 전체 1826건 · 최근 7일 신규 11건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-11 | CVE-2026-140097 | Vite / Vite | - | Unknown | 2026-12-14 |
| 2026-12-10 | CVE-2026-136858 | JetBrains / TeamCity | - | Unknown | 2026-12-13 |
| 2026-12-10 | CVE-2026-147577 | Fortinet / FortiAnalyzer and FortiManager | - | Unknown | 2026-12-13 |
| 2026-12-10 | CVE-2026-0342 | Palo Alto Networks / PAN-OS | - | Unknown | 2026-12-24 |
| 2026-12-10 | CVE-2026-105519 | Microsoft / Windows | - | Unknown | 2026-12-13 |
| 2026-12-09 | CVE-2026-23871 | Meta Platforms / WhatsApp | - | Unknown | 2026-12-23 |
| 2026-12-09 | CVE-2026-52910 | Linux / Kernel | Linux kernel | Unknown | 2026-12-12 |
| 2026-12-09 | CVE-2026-142748 | Microsoft / .NET Framework | - | Known | 2026-12-12 |
| 2026-12-09 | CVE-2026-145717 | F5 / BIG-IP APM | - | Unknown | 2026-12-12 |
| 2026-12-09 | CVE-2026-144435 | F5 / AI Guardrails and Red Team | - | Unknown | 2026-12-23 |
| 2026-12-09 | CVE-2026-131530 | Cisco / Secure Email Gateway | - | Unknown | 2026-12-12 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-13T20:45:53.778Z ~ 2026-12-14T20:47:35.193Z · 새 CVE 414건 · 감시 제품 해당 0건 · 기준 통과 0건 · EPSS 조회 skipped
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 832개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 cbb1501 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 1건

### 서비스: alpha-match (1건 · 패키지 1014개 · lock 4개)
전체: 패키지 1개에 권고 1건 · CVSS 7.0 이상 패키지 0개

**새로 생김 (기준 2026-12-14 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 1개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- minimatch 11.0.9 → 11.0.10 · 최고 CVSS 3.7 · 권고 1건 · CVE-2026-141514

