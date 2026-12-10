# 보안 수집 요약 — 2026-12-11

수집 시각: 2026-12-11T05:49+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 6개 · 새 KEV 6건 (CVE-2026-23871, CVE-2026-52910, CVE-2026-142748, CVE-2026-145717, CVE-2026-144435) · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Opus — oracle-alerts: 식별자 없는 새 줄 3개(새 공지인지 판단 필요)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 6 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Oracle Security Alerts (`oracle-alerts`) — 대상: Oracle Java SE, GraalVM
- 원문: https://www.oracle.com/security-alerts/
- 추가 3줄 / 삭제 1줄 · diff: `runs/2026-12-11/diffs/oracle-alerts.diff` · 전체 텍스트: `state/latest/oracle-alerts.txt`

```text
| </security-alerts/cspudec2026.html> Critical Security Patch Update - December 2026 - Pre-Release Announcement
| Pre-Release
| Rev 2, 8 December 2026
```

#### PHP 연도별 공지 (`php-archive`) — 대상: PHP
- 원문: https://www.php.net/archive/{year}.php
- 추가 5줄 / 삭제 5줄 · diff: `runs/2026-12-11/diffs/php-archive.diff` · 전체 텍스트: `state/latest/php-archive.txt`

```text
SecurityUpcoming Critical PHP Security Release
SecurityUpdated PHP Windows builds for Brotli security fix
SecurityInformational advisory: Session upload progress
SecuritySecurity advisory: Critical remote code execution vulnerabilities, update now
SecurityUpcoming Critical PHP Security Release
```

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 4줄 / 삭제 4줄 · diff: `runs/2026-12-11/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| MEDIUM | </security/cve-2026-59273> CVE-2026-59273 | Spring Security | November 19, 2026 | 8 versions
| HIGH | </security/cve-2026-59330> CVE-2026-59330 | Spring Security | November 19, 2026 | 4 versions
| MEDIUM | </security/cve-2026-59351> CVE-2026-59351 | Spring Web Services | November 19, 2026 | 5 versions
| MEDIUM | </security/cve-2026-59364> CVE-2026-59364 | Spring Integration | November 19, 2026 | 7 versions
```

#### Laravel 보안 권고 (Packagist) (`laravel-packagist`) — 대상: Laravel
- 원문: https://packagist.org/packages/laravel/framework/advisories
- 추가 485줄 / 삭제 171줄 · diff: `runs/2026-12-11/diffs/laravel-packagist.diff` · 전체 텍스트: `state/latest/laravel-packagist.txt`
- 오늘 처음 본 식별자: CVE-2026-48041, GHSA-4829-mfp9-g3rr, GHSA-584h-q53v-xhgf, GHSA-58jq-583v-r2jw, GHSA-95r9-r7qm-3h5q, GHSA-c7rh-m4h3-jw44, GHSA-fm9p-5jp3-v552, GHSA-ghf7-h74p-xxrm, GHSA-hr84-34m6-4g4j, GHSA-jrc9-gpx2-4p3r, GHSA-mgcq-m6gm-6rf9, GHSA-w89r-9vfr-qfrm

```text
(63)
[MEDIUM] <https://github.com/laravel/framework/security/advisories/GHSA-4829-mfp9-g3rr> Operator injection in the two-argument form of whereRelation(), wherePivot() and whereNot()
</security-advisories/PKSA-t3j2-z489-s8s7> PKSA-t3j2-z489-s8s7
<https://github.com/laravel/framework/security/advisories/GHSA-4829-mfp9-g3rr> GHSA-4829-mfp9-g3rr
Affected version: >=13.0.0,<13.46.0|<12.77.0
Reported by:
Maintainer (via GitHub)
Reported:
2026-12-09 09:22 UTC
Last updated:
2026-12-10 17:31 UTC
[MEDIUM] <https://github.com/laravel/framework/security/advisories/GHSA-mgcq-m6gm-6rf9> TrustProxies accepts non-path X-Forwarded-Prefix values, allowing generated URLs and password reset links to point to another host
</security-advisories/PKSA-3hwq-8887-7jyg> PKSA-3hwq-8887-7jyg
<https://github.com/laravel/framework/security/advisories/GHSA-mgcq-m6gm-6rf9> GHSA-mgcq-m6gm-6rf9
Affected version: <12.76.0|>=13.0.0,<13.46.0
Reported by:
Maintainer (via GitHub), FriendsOfPHP/security-advisories
Reported:
2026-12-09 00:00 UTC
Last updated:
2026-12-10 16:35 UTC
[MEDIUM] <https://github.com/laravel/framework/security/advisories/GHSA-95r9-r7qm-3h5q> Memory exhaustion in validation message formatting via placeholders in wildcard array keys
</security-advisories/PKSA-5dj2-fd25-jhbd> PKSA-5dj2-fd25-jhbd
<https://github.com/laravel/framework/security/advisories/GHSA-95r9-r7qm-3h5q> GHSA-95r9-r7qm-3h5q
Affected version: <12.76.0|>=13.0.0,<13.46.0
```

#### Laravel 보안 권고 (GitHub) (`laravel-ghsa`) — 대상: Laravel
- 원문: https://github.com/laravel/framework/security/advisories
- 추가 91줄 / 삭제 55줄 · diff: `runs/2026-12-11/diffs/laravel-ghsa.diff` · 전체 텍스트: `state/latest/laravel-ghsa.txt`

```text
"vulnerable_version_range": ">= 13.0.0, < 13.46.0"
"vulnerable_version_range": ">=12.0.0, <12.76.0"
"vulnerable_version_range": ">=13.0.0, < 13.46.0"
"vulnerable_version_range": ">= 13.0.0, < 13.46.0"
"vulnerable_version_range": ">= 13.0.0, < 13.46.0"
"vulnerable_version_range": ">= 13.0.0, < 13.46.0"
"description": "### Summary\r\n\r\nIf user input is passed as the second argument of whereRelation('rel', 'col', $input), wherePivot('col', $input) or whereNot('col', $input), the input ends up in the operator slot instead of being treated as the value. With $input = \"<>\" or \"!=\" the condition turns into IS NOT NULL and matches every row. Plain where('col', $input) is not affected, which is why most developers don't expect this from the other helpers.\r\n\r\n### Impact\r\n\r\nThis is a logic bypass in the query, not SQL injection. The value is still bound. Only the operator changes, and only to the operators Laravel already allows.\r\n\r\nFixed in \r\n- https://github.com/laravel/framework/pull/62807\r\n- https://github.com/laravel/framework/pull/62883",
"updated_at": "2026-12-10T17:31:23Z",
"vulnerable_version_range": ">=13.0.0, <13.46.0"
},
{
"package": {
"ecosystem": "composer",
"name": "laravel/framework"
},
"patched_versions": "12.77.0",
"vulnerable_functions": [],
"vulnerable_version_range": "<12.77.0"
"vulnerable_version_range": ">= 13.0.0, < 13.45.0"
"vulnerable_version_range": ">= 13.0.0, < 13.45.0"
"vulnerable_version_range": ">= 13.0.0, < 13.45.0"
"vulnerable_version_range": ">= 13.0.0, < 13.44.1"
"vulnerable_version_range": ">= 13.0.0, < 13.43.0"
"vulnerable_version_range": ">= 13.0.0, < 13.38.0"
"vulnerable_version_range": ">= 13.0.0, < 13.43.0"
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 1223줄 / 삭제 148줄 · diff: `runs/2026-12-11/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: CVE-2026-144412, GHSA-78ph-rwjq-v9cp, GHSA-8wxc-r622-4fhx, GHSA-fc57-wfhg-7c2w, GHSA-gmj6-vvh3-fc3j, GHSA-h586-79f8-86p4, RUSTSEC-2026-0662, RUSTSEC-2026-0663, RUSTSEC-2026-0664, RUSTSEC-2026-0665, RUSTSEC-2026-0666, RUSTSEC-2026-0667, RUSTSEC-2026-0668, RUSTSEC-2026-0669, RUSTSEC-2026-0670, RUSTSEC-2026-0671

```text
<updated>2026-12-10T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0663: Vulnerability in gotatun</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0663.html</id>
<updated>2026-12-10T12:00:00+00:00</updated>
<category term="denial-of-service"/>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0663.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0663: Vulnerability in gotatun"/>
<published>2026-12-10T12:00:00+00:00</published>
<summary xml:lang="en">gotatun: oversized UDP datagram stops inbound processing on Windows</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/gotatun/RUSTSEC-2026-0663.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/gotatun/RUSTSEC-2026-0663.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0663">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0663
</h1>
<span class="subtitle">
<p>gotatun: oversized UDP datagram stops inbound processing on Windows</p>
</span>
</header>
<dl>
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-144412** HIGH 7.5 · GotaTun: Oversized UDP datagram can stop default Windows Device reception · 영향: mullvad/gotatun: < 0.10.0
- CVE-2026-48041: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), PHP ChangeLog 8 (`php-changelog-8`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, .NET Announcements, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.09 · 전체 1821건 · 최근 7일 신규 10건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-09 | CVE-2026-23871 | Meta Platforms / WhatsApp | - | Unknown | 2026-12-23 |
| 2026-12-09 | CVE-2026-52910 | Linux / Kernel | Linux kernel | Unknown | 2026-12-12 |
| 2026-12-09 | CVE-2026-142748 | Microsoft / .NET Framework | - | Unknown | 2026-12-12 |
| 2026-12-09 | CVE-2026-145717 | F5 / BIG-IP APM | - | Unknown | 2026-12-12 |
| 2026-12-09 | CVE-2026-144435 | F5 / AI Guardrails and Red Team | - | Unknown | 2026-12-23 |
| 2026-12-09 | CVE-2026-131530 | Cisco / Secure Email Gateway | - | Unknown | 2026-12-12 |
| 2026-12-07 | CVE-2026-145693 | Microsoft / Exchange Server | - | Unknown | 2026-12-10 |
| 2026-12-04 | CVE-2026-139934 | Microsoft / Azure API Management (APIM) | - | Unknown | 2026-12-07 |
| 2026-12-04 | CVE-2026-80325 | Ping Identity / PingIDM | - | Unknown | 2026-12-07 |
| 2026-12-04 | CVE-2026-80326 | Ping Identity / PingIDM | - | Unknown | 2026-12-07 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-10T02:24:14.474Z ~ 2026-12-10T20:41:23.144Z · 새 CVE 766건 · 감시 제품 해당 7건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: Linux kernel 6, sudo 1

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

**새로 생김 (기준 2026-12-10 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 1개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- minimatch 11.0.9 → 11.0.10 · 최고 CVSS 3.7 · 권고 1건 · CVE-2026-141514

