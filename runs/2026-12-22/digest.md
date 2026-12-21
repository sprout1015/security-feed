# 보안 수집 요약 — 2026-12-22

수집 시각: 2026-12-22T05:49+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 5개 · 새 KEV 0건 · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Sonnet (Opus가 필요한 새 항목 없음)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 5 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### PHP 연도별 공지 (`php-archive`) — 대상: PHP
- 원문: https://www.php.net/archive/{year}.php
- 추가 7줄 / 삭제 7줄 · diff: `runs/2026-12-22/diffs/php-archive.diff` · 전체 텍스트: `state/latest/php-archive.txt`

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
- 추가 3줄 / 삭제 3줄 · diff: `runs/2026-12-22/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| MEDIUM | </security/cve-2026-123884> CVE-2026-123884 | Spring AI | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59458> CVE-2026-59458 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59459> CVE-2026-59459 | Spring Security | December 17, 2026 | 6 versions
```

#### Symfony Security Advisories (`symfony-advisories`) — 대상: Symfony, Twig
- 원문: https://symfony.com/blog/category/security-advisories
- 추가 23줄 / 삭제 23줄 · diff: `runs/2026-12-22/diffs/symfony-advisories.diff` · 전체 텍스트: `state/latest/symfony-advisories.txt`
- 오늘 처음 본 식별자: CVE-2026-156285, CVE-2026-156286, CVE-2026-156287, CVE-2026-156288

```text
CVE-2026-156288 Sandbox `__toString()` policy bypass via the array union and arithmetic operators
Sandbox `__toString()` policy bypass via the array union and arithmetic operators
December 21, 2026
</blog/category/security-advisories> #Security Advisories
#Twig
CVE-2026-156287 Sandbox bypass when renders that use the `sandbox` tag or a sandboxed `include()` run interleaved
Sandbox bypass when renders that use the `sandbox` tag or a sandboxed `include()` run interleaved
December 21, 2026
</blog/category/security-advisories> #Security Advisories
#Twig
CVE-2026-156286 Macros, and blocks defined in macros, ignore the strategy of an enclosing autoescape tag
Macros, and blocks defined in macros, ignore the strategy of an enclosing autoescape tag
December 21, 2026
</blog/category/security-advisories> #Security Advisories
#Twig
CVE-2026-156285 Blocks of embed tags ignore the strategy of an enclosing autoescape tag
Blocks of embed tags ignore the strategy of an enclosing autoescape tag
December 21, 2026
</blog/category/security-advisories> #Security Advisories
#Twig
Take the exam at home
Peruse our complete Symfony & PHP solutions catalog for your web development needs.
Put the code quality back at the heart of your project
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-22/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-21.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 939줄 / 삭제 1줄 · diff: `runs/2026-12-22/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: GHSA-45gv-27rj-p9hg, GHSA-5wm5-prvm-whmh, GHSA-847h-2gmw-xp5h, GHSA-88h7-52fr-r3r8, GHSA-f7mj-mq4w-h54w, GHSA-pmx6-3xfv-mh87, RUSTSEC-2026-0695, RUSTSEC-2026-0696, RUSTSEC-2026-0697, RUSTSEC-2026-0698, RUSTSEC-2026-0699, RUSTSEC-2026-0700, RUSTSEC-2026-0701, RUSTSEC-2026-0702, RUSTSEC-2026-0703, RUSTSEC-2026-0704

```text
<updated>2026-12-21T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0699: Vulnerability in matrix-sdk-crypto</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0699.html</id>
<updated>2026-12-21T12:00:00+00:00</updated>
<category term="crypto-failure"/>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0699.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0699: Vulnerability in matrix-sdk-crypto"/>
<published>2026-12-21T12:00:00+00:00</published>
<summary xml:lang="en">Additional unverified keys are allowed in a user identity to act as a master-signing key</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/matrix-sdk-crypto/RUSTSEC-2026-0699.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/matrix-sdk-crypto/RUSTSEC-2026-0699.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0699">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0699
</h1>
<span class="subtitle">
<p>Additional unverified keys are allowed in a user identity to act as a master-signing key</p>
</span>
</header>
<dl>
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-156285** LOW 2.3 · Blocks of embed tags ignore the strategy of an enclosing autoescape tag · 영향: Twig/twig/twig: <3.32.1
- **CVE-2026-156286** LOW 2.3 · Macros, and blocks defined in macros, ignore the strategy of an enclosing autoescape tag · 영향: Twig/twig/twig: <3.32.1
- **CVE-2026-156287** HIGH 7.7 · Sandbox bypass when renders that use the `sandbox` tag or a sandboxed `include()` run interleaved · 영향: Twig/twig/twig: <3.32.1
- **CVE-2026-156288** MEDIUM 5.3 · Sandbox `__toString()` policy bypass via the array union and arithmetic operators · 영향: Twig/twig/twig: <3.32.1

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Django Security Archive, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.18 · 전체 1861건 · 최근 7일 신규 37건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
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
| 2026-12-16 | CVE-2022-32793 | Apple / Multiple Products | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2022-26771 | Apple / Multiple Products | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2024-3157 | Google / Chromium | - | Unknown | 2026-12-30 |
| 2026-12-16 | CVE-2026-120017 | SAP / NetWeaver AS ABAP and ABAP Platform | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2025-29927 | Vercel / Next.js | Next.js | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2026-86934 | Claris / FileMaker Server | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2026-58072 | Veeam / Service Provider Console | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2026-58073 | Veeam / Service Provider Console | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2026-41225 | F5 / BIG-IP | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2025-54249 | Adobe / Experience Manager | - | Unknown | 2026-12-30 |
| 2026-12-16 | CVE-2025-4576 | Liferay / Portal and DXP | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2025-4123 | Grafana / Grafana | - | Unknown | 2026-12-30 |
| 2026-12-16 | CVE-2025-4388 | Liferay / Portal and DXP | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2025-46337 | ADOdb / ADOdb | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2024-38474 | Apache / HTTP Server | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2024-25608 | Liferay / Portal and DXP | - | Unknown | 2026-12-30 |
| 2026-12-16 | CVE-2024-37152 | Argo Project / Argo CD | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2023-45648 | Apache / Tomcat | Apache Tomcat | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2022-0342 | Zyxel / Multiple Firewalls | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2026-142383 | Fortinet / FortiWeb | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2026-131524 | Cisco / Secure Firewall Adaptive Security Appliance (ASA) Software and Secure Firewall Threat Defense (FTD) Software | - | Unknown | 2026-12-19 |
| 2026-12-16 | CVE-2026-145705 | Microsoft / Windows | - | Unknown | 2026-12-19 |
| 2026-12-15 | CVE-2026-142119 | ONLYOFFICE / Workspace | - | Unknown | 2026-12-18 |
| 2026-12-15 | CVE-2026-123903 | Broadcom / VMware vCenter Server | - | Unknown | 2026-12-18 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-20T19:48:15.917Z ~ 2026-12-21T20:49:13.957Z · 새 CVE 621건 · 감시 제품 해당 2건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: Linux kernel 2

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 844개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 97b9d51 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 0건

### 서비스: alpha-match (0건 · 패키지 1025개 · lock 4개)
전체: 패키지 0개에 권고 0건 · CVSS 7.0 이상 패키지 0개

**새로 생김 (기준 2026-12-21 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

