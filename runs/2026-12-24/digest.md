# 보안 수집 요약 — 2026-12-24

수집 시각: 2026-12-24T05:49+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 5개 · 새 KEV 4건 (CVE-2026-156442, CVE-2026-156441, CVE-2026-125615, CVE-2026-144980) · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Sonnet (Opus가 필요한 새 항목 없음)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 5 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### PHP 연도별 공지 (`php-archive`) — 대상: PHP
- 원문: https://www.php.net/archive/{year}.php
- 추가 7줄 / 삭제 7줄 · diff: `runs/2026-12-24/diffs/php-archive.diff` · 전체 텍스트: `state/latest/php-archive.txt`

```text
All PHP 8.2, PHP 8.3, PHP 8.4, PHP 8.5, and PHP 8.6 users are encouraged to upgrade to these version.
SecurityUpcoming Critical PHP Security Release
SecurityUpcoming Critical PHP Security Release
SecurityUpdated PHP Windows builds for Brotli security fix
SecurityInformational advisory: Session upload progress
SecuritySecurity advisory: Critical remote code execution vulnerabilities, update now
SecurityUpcoming Critical PHP Security Release
```

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 4줄 / 삭제 4줄 · diff: `runs/2026-12-24/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| HIGH | </security/cve-2026-123897> CVE-2026-123897 | Spring Framework | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-123901> CVE-2026-123901 | Spring Cloud Gateway | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59402> CVE-2026-59402 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59451> CVE-2026-59451 | Spring Framework | December 17, 2026 | 9 versions
```

#### Express Security Updates (`express-security-updates`) — 대상: Express
- 원문: https://expressjs.com/en/advanced/security-updates.html
- 추가 1줄 / 삭제 78줄 · diff: `runs/2026-12-24/diffs/express-security-updates.diff` · 전체 텍스트: `state/latest/express-security-updates.txt`

```text
<https://github.com/expressjs/express/security/advisories> Redirecting to https://github.com/expressjs/express/security/advisories
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-24/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-23.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 760줄 / 삭제 140줄 · diff: `runs/2026-12-24/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: GHSA-ghm4-992v-x4fj, RUSTSEC-2024-0451, RUSTSEC-2026-0715, RUSTSEC-2026-0716, RUSTSEC-2026-0717, RUSTSEC-2026-0718, RUSTSEC-2026-0719

```text
<updated>2026-12-23T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0717: Unsoundness in tao</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0717.html</id>
<updated>2026-12-23T12:00:00+00:00</updated>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0717.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0717: Unsoundness in tao"/>
<published>2026-12-23T12:00:00+00:00</published>
<summary xml:lang="en">Null pointer dereference if no X11 display can be opened</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/tao/RUSTSEC-2026-0717.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/tao/RUSTSEC-2026-0717.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0717">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0717
</h1>
<span class="subtitle">
<p>Null pointer dereference if no X11 display can be opened</p>
</span>
</header>
<dl>
<dt id="reported">Reported</dt>
```

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Django Security Archive, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.23 · 전체 1867건 · 최근 7일 신규 19건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-23 | CVE-2026-156442 | Quantum / CatDV | - | Unknown | 2026-12-26 |
| 2026-12-23 | CVE-2026-156441 | Quantum / CatDV | - | Unknown | 2026-12-26 |
| 2026-12-23 | CVE-2026-125615 | Six Apart / Movable Type | - | Unknown | 2026-12-26 |
| 2026-12-23 | CVE-2026-144980 | Six Apart / Movable Type | - | Unknown | 2026-12-26 |
| 2026-12-22 | CVE-2026-138442 | ServiceNow / ServiceNow AI Platform | - | Unknown | 2026-12-25 |
| 2026-12-22 | CVE-2026-145459 | Apple / iOS and iPadOS | - | Unknown | 2026-12-25 |
| 2026-12-18 | CVE-2026-152070 | Acronis / Acronis Backup | - | Unknown | 2027-01-01 |
| 2026-12-18 | CVE-2026-152079 | Acronis / Acronis Backup | - | Unknown | 2027-01-01 |
| 2026-12-18 | CVE-2026-146888 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-146879 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-146868 | Mitel / MiCollab and MiVoice | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-146859 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-146857 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-155117 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-155111 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-155112 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-17 | CVE-2026-151754 | Barracuda Networks / Email Security Gateway (ESG) | - | Unknown | 2026-12-20 |
| 2026-12-17 | CVE-2026-154269 | Drupal / Core | - | Unknown | 2026-12-20 |
| 2026-12-17 | CVE-2026-133146 | Ping Identity / PingAM | - | Unknown | 2026-12-20 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-22T20:43:35.847Z ~ 2026-12-23T20:45:13.128Z · 새 CVE 737건 · 감시 제품 해당 4건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: Linux kernel 4

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 844개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 97b9d51 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 1건

### 서비스: alpha-match (1건 · 패키지 1025개 · lock 4개)
전체: 패키지 1개에 권고 1건 · CVSS 7.0 이상 패키지 1개

**새로 생김 (기준 2026-12-23 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 1개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- es-toolkit 1.43.0 → 1.53.1 · 최고 CVSS 8.1 · 권고 1건 · CVE-2026-144776

