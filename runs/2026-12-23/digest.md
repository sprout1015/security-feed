# 보안 수집 요약 — 2026-12-23

수집 시각: 2026-12-23T05:49+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 5개 · 새 KEV 2건 (CVE-2026-138442, CVE-2026-145459) · 레이더 대상 CVE 0건 · 라이브러리 새 항목 1건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Opus — 라이브러리 새 항목·새 권고 1건
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 5 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### PHP 연도별 공지 (`php-archive`) — 대상: PHP
- 원문: https://www.php.net/archive/{year}.php
- 추가 7줄 / 삭제 7줄 · diff: `runs/2026-12-23/diffs/php-archive.diff` · 전체 텍스트: `state/latest/php-archive.txt`

```text
All PHP 8.2, PHP 8.3, PHP 8.4, PHP 8.5, and PHP 8.6 users are encouraged to upgrade to these versions.
Security </news/2026-12-16-1/upcoming-critical-php-security-release> Upcoming Critical PHP Security Release
Security </news/2026-11-18-1/upcoming-critical-php-security-release> Upcoming Critical PHP Security Release
Security </news/2026-10-26-1/updated-php-windows-builds-for-brotli-security-fix> Updated PHP Windows builds for Brotli security fix
Security </news/2026-10-23-1/informational-advisory-session-upload-progress> Informational advisory: Session upload progress
Security </news/2026-10-21-5/security-advisory-critical-remote-code-execution-vulnerabilities-update-now> Security advisory: Critical remote code execution vulnerabilities, update now
Security </news/2026-10-20-1/upcoming-critical-php-security-release> Upcoming Critical PHP Security Release
```

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 2줄 / 삭제 2줄 · diff: `runs/2026-12-23/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| MEDIUM | </security/cve-2026-59402> CVE-2026-59402 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59461> CVE-2026-59461 | Spring Cloud Gateway | December 17, 2026 | 7 versions
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-23/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-22.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 1218줄 / 삭제 1011줄 · diff: `runs/2026-12-23/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: GHSA-43q9-cfqw-qrgw, GHSA-5gv2-42f9-wxj6, GHSA-hj94-g986-h9r7, GHSA-m9f3-8c77-j6v5, GHSA-p9j3-gfcv-m6fg, GHSA-vqwq-233m-mhm2, GHSA-wx7m-jcj4-mpg3, RUSTSEC-2026-0705, RUSTSEC-2026-0706, RUSTSEC-2026-0707, RUSTSEC-2026-0708, RUSTSEC-2026-0709, RUSTSEC-2026-0710, RUSTSEC-2026-0711, RUSTSEC-2026-0712, RUSTSEC-2026-0713, RUSTSEC-2026-0714

```text
<updated>2026-12-22T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0709: Vulnerability in rquickjs-sys</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0709.html</id>
<updated>2026-12-22T12:00:00+00:00</updated>
<category term="memory-corruption"/>
<category term="code-execution"/>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0709.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0709: Vulnerability in rquickjs-sys"/>
<published>2026-12-22T12:00:00+00:00</published>
<summary xml:lang="en">`rquickjs-sys` before 0.15.0 vendors a quickjs-ng snapshot with known use-after-free bugs</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/rquickjs-sys/RUSTSEC-2026-0709.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/rquickjs-sys/RUSTSEC-2026-0709.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0709">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0709
</h1>
<span class="subtitle">
<p>
<code>rquickjs-sys</code> before 0.15.0 vendors a quickjs-ng snapshot with known use-after-free bugs</p>
</span>
```

#### OpenSSL Vulnerabilities (`openssl-vulns`) — 대상: OpenSSL
- 원문: https://openssl-library.org/news/vulnerabilities/
- 추가 152줄 / 삭제 0줄 · diff: `runs/2026-12-23/diffs/openssl-vulns.diff` · 전체 텍스트: `state/latest/openssl-vulns.txt`
- 오늘 처음 본 식별자: CVE-2026-120664, CVE-2026-121481, CVE-2026-95690

```text
<#CVE-2026-120664>
CVE-2026-120664
Severity
Low
Published at
22 December 2026
Title
Quadratic RFC 3779 Path Validation Cost on Non-Canonical IPAddrBlocks Extensions
Found by
Anthropic's OSS Scanner.
Fix developed by
Bob Beck
Affected
from 4.1.0 before 4.1.2
from 4.0.0 before 4.0.5
from 3.5.0 before 3.5.11
from 3.0.0 before 3.0.25
from 1.1.1 before 1.1.1zl
from 1.0.2 before 1.0.2zu
References
<https://www.cve.org/CVERecord?id=CVE-2026-120664> CVE Record
OpenSSL Advisory
4.1.2 git commit
4.0.5 git commit
3.5.11 git commit
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-120664** HIGH 7.5 · Quadratic RFC 3779 Path Validation Cost on Non-Canonical IPAddrBlocks Extensions · 영향: OpenSSL Projects/OpenSSL Library: 4.1.0 ~ <4.1.2, 4.0.0 ~ <4.0.5, 3.5.0 ~ <3.5.11, 3.0.0 ~ <3.0.25, 1.1.1 ~ <1.1.1zl, 1.0.2 ~ <1.0.2zu
- **CVE-2026-121481** MEDIUM 5.9 · Integer Overflow in EVP_EncodeBlock() with Very Large Input Lengths · 영향: OpenSSL Projects/OpenSSL Library: 4.1.0 ~ <4.1.2, 4.0.0 ~ <4.0.5
- **CVE-2026-95690** MEDIUM 5.3 · Excessive Memory Allocation in DTLS Handshake Message Reassembly · 영향: OpenSSL Projects/OpenSSL Library: 4.1.0 ~ <4.1.2, 4.0.0 ~ <4.0.5, 3.5.0 ~ <3.5.11, 3.0.0 ~ <3.0.25, 1.1.1 ~ <1.1.1zl, 1.0.2 ~ <1.0.2zu

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.22 · 전체 1863건 · 최근 7일 신규 37건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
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

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-21T20:49:13.957Z ~ 2026-12-22T20:43:35.847Z · 새 CVE 1212건 · 감시 제품 해당 551건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: Linux kernel 548, PHP 2, OpenSSL 1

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

**새로 생김 (기준 2026-12-22 대비, 1개)** — 루틴은 이것만 새로 판단한다
- es-toolkit 1.43.0 → 1.53.1 · 최고 CVSS 8.1 · 권고 1건 · CVE-2026-144776

**해결됨 (0개)**
- 없음

