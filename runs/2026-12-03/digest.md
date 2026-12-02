# 보안 수집 요약 — 2026-12-03

수집 시각: 2026-12-03T00:37+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 7개 · 새 KEV 0건 · 레이더 대상 CVE 24건 · 라이브러리 새 항목 0건 · 해결 1건
- 조용한 날: 아니오
- 담당 모델: Opus — 레이더 기준 통과 CVE: CVE-2026-59367, CVE-2026-59411, CVE-2026-59414, CVE-2026-59417, CVE-2026-59378; nodejs-vuln-rss: 식별자 없는 새 줄 9개(새 공지인지 판단 필요); nodejs-vuln-blog: 식별자 없는 새 줄 3개(새 공지인지 판단 필요)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 7 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`) — 대상: Node.js
- 원문: https://nodejs.org/en/feed/vulnerability.xml
- 추가 9줄 / 삭제 1줄 · diff: `runs/2026-12-03/diffs/nodejs-vuln-rss.diff` · 전체 텍스트: `state/latest/nodejs-vuln-rss.txt`

```text
<lastBuildDate>Wed, 02 Dec 2026 15:36:41 GMT</lastBuildDate>
<![CDATA[Wednesday, December 9, 2026 Security Releases]]>
</title>
<link>https://nodejs.org/en/blog/vulnerability/december-2026-security-releases</link>
<guid isPermaLink="false">/blog/vulnerability/december-2026-security-releases?1796212800000</guid>
<pubDate>Wed, 02 Dec 2026 12:00:00 GMT</pubDate>
</item>
<item>
<title>
```

#### Node.js 보안 릴리스 블로그 (`nodejs-vuln-blog`) — 대상: Node.js
- 원문: https://nodejs.org/en/blog/vulnerability
- 추가 3줄 / 삭제 3줄 · diff: `runs/2026-12-03/diffs/nodejs-vuln-blog.diff` · 전체 텍스트: `state/latest/nodejs-vuln-blog.txt`

```text
</en/blog/vulnerability/december-2026-security-releases>
Wednesday, December 9, 2026 Security Releases
Vulnerabilities </en/blog/vulnerability/december-2026-security-releases> Wednesday, December 9, 2026 Security Releases
```

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 9줄 / 삭제 9줄 · diff: `runs/2026-12-03/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| MEDIUM | </security/cve-2026-59273> CVE-2026-59273 | Spring Security | November 19, 2026 | 8 versions
| HIGH | </security/cve-2026-59333> CVE-2026-59333 | Spring Security | November 19, 2026 | 2 versions
| LOW | </security/cve-2026-59336> CVE-2026-59336 | Spring AI | November 19, 2026 | 4 versions
| HIGH | </security/cve-2026-59338> CVE-2026-59338 | Spring AI | November 19, 2026 | 4 versions
| MEDIUM | </security/cve-2026-59349> CVE-2026-59349 | Spring Web Services | November 19, 2026 | 5 versions
| MEDIUM | </security/cve-2026-59350> CVE-2026-59350 | Spring Web Services | November 19, 2026 | 5 versions
| MEDIUM | </security/cve-2026-59351> CVE-2026-59351 | Spring Web Services | November 19, 2026 | 5 versions
| MEDIUM | </security/cve-2026-59353> CVE-2026-59353 | Spring Web Services | November 19, 2026 | 5 versions
| HIGH | </security/cve-2026-59361> CVE-2026-59361 | Spring AI | November 19, 2026 | 4 versions
```

#### Laravel 보안 권고 (GitHub) (`laravel-ghsa`) — 대상: Laravel
- 원문: https://github.com/laravel/framework/security/advisories
- 추가 173줄 / 삭제 0줄 · diff: `runs/2026-12-03/diffs/laravel-ghsa.diff` · 전체 텍스트: `state/latest/laravel-ghsa.txt`
- 오늘 처음 본 식별자: GHSA-58jq-583v-r2jw, GHSA-c7rh-m4h3-jw44, GHSA-hr84-34m6-4g4j, GHSA-jrc9-gpx2-4p3r, GHSA-w89r-9vfr-qfrm

```text
{
"cve_id": null,
"cvss": {
"score": 2.6,
"vector_string": "CVSS:3.1/AV:N/AC:H/PR:L/UI:R/S:U/C:N/I:L/A:N"
},
"cwe_ids": [
"CWE-79"
],
"description": "### Summary\r\n\r\nWhen Markdown::withSecuredEncoding() is enabled, values echoed with {{ }} in Markdown mail templates are not escaped for double quotes, single quotes or ampersands. A value rendered inside an HTML attribute can break out of it and inject additional attributes into the email. Applications that do not enable withSecuredEncoding() are not affected.\r\n\r\n### Impact\r\n\r\nApplications that enable Markdown::withSecuredEncoding() and render user-controlled data inside an HTML attribute in a Markdown mail template, including via the mail::button URL, allow attribute injection into the generated email. This can alter link targets or styling for phishing, and leads to XSS where the mailable is rendered in a context that executes script.\r\n\r\nFixed in https://github.com/laravel/framework/pull/62597",
"ghsa_id": "GHSA-58jq-583v-r2jw",
"html_url": "https://github.com/laravel/framework/security/advisories/GHSA-58jq-583v-r2jw",
"published_at": "2026-12-02T09:56:00Z",
"severity": "low",
"summary": "HTML attribute injection in Markdown mail when Markdown::withSecuredEncoding() is enabled",
"updated_at": "2026-12-02T09:56:00Z",
"vulnerabilities": [
{
"package": {
"ecosystem": "composer",
"name": "laravel/framework"
},
"patched_versions": ">=13.44.1",
"vulnerable_functions": [],
"vulnerable_version_range": ">= 13.0.0, <13.44.1"
```

#### Django Security Archive (`django-security`) — 대상: Django
- 원문: https://docs.djangoproject.com/en/dev/releases/security/
- 추가 50줄 / 삭제 1줄 · diff: `runs/2026-12-03/diffs/django-security.diff` · 전체 텍스트: `state/latest/django-security.txt`
- 오늘 처음 본 식별자: CVE-2026-115868, CVE-2026-119642, CVE-2026-124827, CVE-2026-125673, CVE-2026-127929, CVE-2026-132092, CVE-2026-132809

```text
December 2, 2026 - <https://www.cve.org/CVERecord?id=CVE-2026-124827> CVE 2026-124827¶
Server-side file-write via RasterField assignment.
<https://www.djangoproject.com/weblog/2026/dec/02/security-releases/> Full description
Django 6.1 (patch)
Django 6.0 (patch)
Django 5.2 (patch)
December 2, 2026 - <https://www.cve.org/CVERecord?id=CVE-2026-115868> CVE 2026-115868¶
Potential cross-site scripting vulnerability in truncatechars_html.
<https://www.djangoproject.com/weblog/2026/dec/02/security-releases/> Full description
Django 6.1 (patch)
Django 6.0 (patch)
Django 5.2 (patch)
December 2, 2026 - <https://www.cve.org/CVERecord?id=CVE-2026-125673> CVE 2026-125673¶
Potential cache poisoning via dot segments in request paths.
<https://www.djangoproject.com/weblog/2026/dec/02/security-releases/> Full description
Django 6.1 (patch)
Django 6.0 (patch)
Django 5.2 (patch)
December 2, 2026 - <https://www.cve.org/CVERecord?id=CVE-2026-119642> CVE 2026-119642¶
Information leakage in admin changelist via “pk” alias for OneToOneField.
<https://www.djangoproject.com/weblog/2026/dec/02/security-releases/> Full description
Django 6.1 (patch)
Django 6.0 (patch)
Django 5.2 (patch)
December 2, 2026 - <https://www.cve.org/CVERecord?id=CVE-2026-127929> CVE 2026-127929¶
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 11줄 / 삭제 11줄 · diff: `runs/2026-12-03/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
Microsoft Security Advisory CVE-2026-109478 - ASP.NET Core Denial of Service Vulnerability
.NET 8.0.NET 9.0Patch-TuesdaySecurity
dotnet/announcements#515 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-114150 - ASP.NET Core Information Disclosure Vulnerability
.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#514 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-109481 - ASP.NET Core Elevation of Privilege Vulnerability
.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#506 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-118749 - ASP.NET Core Denial of Service Vulnerability
dotnet/announcements#505 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 148줄 / 삭제 515줄 · diff: `runs/2026-12-03/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: RUSTSEC-2025-0174, RUSTSEC-2026-0627

```text
<updated>2026-12-02T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2025-0174: cargo-component is unmaintained</title>
<id>https://rustsec.org/advisories/RUSTSEC-2025-0174.html</id>
<updated>2026-12-02T12:00:00+00:00</updated>
<link href="https://rustsec.org/advisories/RUSTSEC-2025-0174.html" rel="alternate" type="text/html" title="RUSTSEC-2025-0174: cargo-component is unmaintained"/>
<published>2026-12-02T12:00:00+00:00</published>
<summary xml:lang="en">cargo-component is unmaintained</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/cargo-component/RUSTSEC-2025-0174.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/cargo-component/RUSTSEC-2025-0174.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2025-0174">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2025-0174
</h1>
<span class="subtitle">
<p>cargo-component is unmaintained</p>
</span>
</header>
<dl>
<dt id="reported">Reported</dt>
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-115868** MEDIUM 6.1 · Potential cross-site scripting vulnerability in truncatechars_html · 영향: djangoproject/Django: 6.1 ~ <6.1.4, 6.0 ~ <6.0.11, 5.2 ~ <5.2.20
- **CVE-2026-119642** MEDIUM 5.1 · Information leakage in admin changelist via "pk" alias for OneToOneField · 영향: djangoproject/Django: 6.1 ~ <6.1.4, 6.0 ~ <6.0.11, 5.2 ~ <5.2.20
- **CVE-2026-124827** HIGH 8.8 · Server-side file-write via RasterField assignment · 영향: djangoproject/Django: 6.1 ~ <6.1.4, 6.0 ~ <6.0.11, 5.2 ~ <5.2.20
- **CVE-2026-125673** MEDIUM 6.3 · Potential cache poisoning via dot segments in request paths · 영향: djangoproject/Django: 6.1 ~ <6.1.4, 6.0 ~ <6.0.11, 5.2 ~ <5.2.20
- **CVE-2026-127929** MEDIUM 5.1 · Information leakage in admin changelist via reverse relations · 영향: djangoproject/Django: 6.1 ~ <6.1.4, 6.0 ~ <6.0.11, 5.2 ~ <5.2.20
- **CVE-2026-132092** CRITICAL 9.8 · Potential SQL injection in range and in lookups · 영향: djangoproject/Django: 6.1 ~ <6.1.4, 6.0 ~ <6.0.11, 5.2 ~ <5.2.20
- **CVE-2026-132809** MEDIUM 6.9 · Heap buffer overflow in OGRGeometry.wkb · 영향: djangoproject/Django: 6.1 ~ <6.1.4, 6.0 ~ <6.0.11, 5.2 ~ <5.2.20

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Symfony Security Advisories (`symfony-advisories`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.11.30 · 전체 1810건 · 최근 7일 신규 5건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-11-30 | CVE-2026-125160 | TYPO3 / TYPO3 CMS | - | Unknown | 2026-12-14 |
| 2026-11-30 | CVE-2026-61500 | Rejetto / HTTP File Server (HFS) | - | Unknown | 2026-12-03 |
| 2026-11-27 | CVE-2026-120705 | OSGeo / GeoServer | - | Unknown | 2026-11-30 |
| 2026-11-27 | CVE-2026-129243 | OSGeo / GeoServer | - | Unknown | 2026-11-30 |
| 2026-11-27 | CVE-2026-136716 | Drupal / Core | - | Unknown | 2026-11-30 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-01T20:36:59.337Z ~ 2026-12-02T15:24:17.623Z · 새 CVE 431건 · 감시 제품 해당 85건 · 기준 통과 24건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

### 인벤토리 제품

- **CVE-2026-59367** [Spring] CVSS 9.4 · Embedded Test LDAP Server Binds to All Network Interfaces with a Hardcoded Administrative Credential in Spring LDAP
  - 영향 범위(공식 레코드): Spring/Spring LDAP: 4.1.0 ~ <4.1.2.1, 4.0.0 ~ <4.0.6.1, 3.3.0 ~ <3.3.10, 3.2.0 ~ <3.2.20, <2.4.7, 4.1.0 ~ <4.1.3, 4.0.0 ~ <4.0.7 · https://www.cve.org/CVERecord?id=CVE-2026-59367
- **CVE-2026-59411** [Spring] CVSS 9.1 · Spring Boot Cloud Foundry auto-config disables default servlet security
  - 영향 범위(공식 레코드): Spring/Spring Boot: 4.1.0 ~ <4.1.2.1, 4.0.0 ~ <4.0.9.1, 3.5.0 ~ <3.5.18, 4.1.0 ~ <4.1.3, 4.0.0 ~ <4.0.10 · https://www.cve.org/CVERecord?id=CVE-2026-59411
- **CVE-2026-59414** [Spring] CVSS 9.1 · Possible authorization bypass due to mismatched path normalization
  - 영향 범위(공식 레코드): Spring/Spring Boot: 4.1.0 ~ <4.1.2.1, 4.0.0 ~ <4.0.9.1, 3.5.0 ~ <3.5.18, 3.0.0 ~ <3.4.19, <2.7.36, 4.1.0 ~ <4.1.3, 4.0.0 ~ <4.0.10 · https://www.cve.org/CVERecord?id=CVE-2026-59414
- **CVE-2026-59417** [Spring] CVSS 9.1 · Cross-User Information Disclosure and Cache Poisoning in Spring AI Redis Semantic Cache
  - 영향 범위(공식 레코드): Spring/Spring AI: 2.0.0 ~ <2.0.2.1, 1.1.0 ~ <1.1.10, 1.0.0 ~ <1.0.11, 2.0.0 ~ <2.0.3 · https://www.cve.org/CVERecord?id=CVE-2026-59417
- **CVE-2026-59378** [Spring] CVSS 8.2 (인벤토리 제품) · Authentication Bypass under Actuator Health Endpoints on Jersey
  - 영향 범위(공식 레코드): Spring/Spring Boot: 4.1.0 ~ <4.1.2.1, 4.0.0 ~ <4.0.9.1, 3.5.0 ~ <3.5.18, 3.0.0 ~ <3.4.19, 4.1.0 ~ <4.1.3, 4.0.0 ~ <4.0.10 · https://www.cve.org/CVERecord?id=CVE-2026-59378
- **CVE-2026-59383** [Spring] CVSS 8.0 (인벤토리 제품) · Spring Integration JdbcMessageStore Allow-List Bypass Leading to Unsafe Deserialization
  - 영향 범위(공식 레코드): Spring/Spring Integration: 7.1.0 ~ <7.1.2.1, 7.0.0 ~ <7.0.7.1, 6.5.0 ~ <6.5.12, 6.4.0 ~ <6.4.14, 7.1.0 ~ <7.1.3, 7.0.0 ~ <7.0.8 · https://www.cve.org/CVERecord?id=CVE-2026-59383
- **CVE-2026-59331** [Spring] CVSS 7.5 (인벤토리 제품) · Spring Security RSocket Basic Authentication Decoder Enables Denial of Service via Unbounded Allocation
  - 영향 범위(공식 레코드): Spring/Spring Security: 7.1.0 ~ <7.1.2.1, 7.0.0 ~ <7.0.8.1, 6.5.0 ~ <6.5.13, 6.0.0 ~ <6.4.20, 5.8.0 ~ <5.8.29, 5.7.0 ~ <5.7.27, 7.1.0 ~ <7.1.3, 7.0.0 ~ <7.0.9 · https://www.cve.org/CVERecord?id=CVE-2026-59331
- **CVE-2026-59338** [Spring] CVSS 7.5 (인벤토리 제품) · Unbounded Tika text extraction can exhaust JVM memory
  - 영향 범위(공식 레코드): Spring/Spring AI: 2.0.0 ~ <2.0.2.1, 1.1.0 ~ <1.1.10, 1.0.0 ~ <1.0.11, 2.0.0 ~ <2.0.3 · https://www.cve.org/CVERecord?id=CVE-2026-59338
- **CVE-2026-59339** [Spring] CVSS 7.5 (인벤토리 제품) · Denial of Service via uncontrolled recursion in FilterExpressionTextParser
  - 영향 범위(공식 레코드): Spring/Spring AI: 2.0.0 ~ <2.0.2.1, 1.1.0 ~ <1.1.10, 1.0.0 ~ <1.0.11, 2.0.0 ~ <2.0.3 · https://www.cve.org/CVERecord?id=CVE-2026-59339
- **CVE-2026-59344** [Spring] CVSS 7.5 (인벤토리 제품) · User-controlled filter keys can bypass Coherence metadata filtering
  - 영향 범위(공식 레코드): Spring/Spring AI: 2.0.0 ~ <2.0.2.1, 1.1.0 ~ <1.1.10, 1.0.0 ~ <1.0.11, 2.0.0 ~ <2.0.3 · https://www.cve.org/CVERecord?id=CVE-2026-59344
- **CVE-2026-59345** [Spring] CVSS 7.5 (인벤토리 제품) · Denial of Service via regex-recursion
  - 영향 범위(공식 레코드): Spring/Spring AI: 2.0.0 ~ <2.0.2.1, 1.1.0 ~ <1.1.10, 1.0.0 ~ <1.0.11, 2.0.0 ~ <2.0.3 · https://www.cve.org/CVERecord?id=CVE-2026-59345
- **CVE-2026-59361** [Spring] CVSS 7.5 (인벤토리 제품) · RediSearch Query Injection and Tenant Isolation Bypass in RedisFilterExpressionConverter
  - 영향 범위(공식 레코드): Spring/Spring AI: 2.0.0 ~ <2.0.2.1, 1.1.0 ~ <1.1.10, 1.0.0 ~ <1.0.11, 2.0.0 ~ <2.0.3 · https://www.cve.org/CVERecord?id=CVE-2026-59361
- **CVE-2026-59369** [Spring] CVSS 7.5 (인벤토리 제품) · Typesense Vector Store filter expression injection bypasses tenant isolation
  - 영향 범위(공식 레코드): Spring/Spring AI: 2.0.0 ~ <2.0.2.1, 1.1.0 ~ <1.1.10, 1.0.0 ~ <1.0.11, 2.0.0 ~ <2.0.3 · https://www.cve.org/CVERecord?id=CVE-2026-59369
- **CVE-2026-59374** [Spring] CVSS 7.5 (인벤토리 제품) · Spring Framework Data Binding vulnerability on indexed data types
  - 영향 범위(공식 레코드): Spring/Spring Framework: 7.0.0 ~ <7.0.10.1, 6.2.0 ~ <6.2.21, 6.1.0 ~ <6.1.30, 6.0.0 ~ <6.0.33, 5.3.0 ~ <5.3.51, <5.2.27.RELEASE, 7.0.0 ~ <7.0.11 · https://www.cve.org/CVERecord?id=CVE-2026-59374
- **CVE-2026-59425** [Spring] CVSS 7.5 (인벤토리 제품) · Spring Cloud Gateway JsonToGrpc Filter Leaks gRPC ManagedChannel Resources
  - 영향 범위(공식 레코드): Spring/Spring Cloud Gateway: 5.0.0 ~ <5.0.4.1, 4.3.0 ~ <4.3.7, 4.2.0 ~ <4.2.11, 3.1.4 ~ <3.1.15, 5.0.0 ~ <5.0.5 · https://www.cve.org/CVERecord?id=CVE-2026-59425
- **CVE-2026-59426** [Spring] CVSS 7.5 (인벤토리 제품) · Spring Cloud Gateway Global LocalResponseCache Leaks Responses Across Routes
  - 영향 범위(공식 레코드): Spring/Spring Cloud Gateway: 5.0.0 ~ <5.0.4.1, 4.3.0 ~ <4.3.7, 4.0.0 ~ <4.2.11, 5.0.0 ~ <5.0.5 · https://www.cve.org/CVERecord?id=CVE-2026-59426
- **CVE-2026-59427** [Spring] CVSS 7.5 (인벤토리 제품) · Spring Cloud Gateway LocalResponseCache Stores private and no-store Responses, Leaking Authenticated Content
  - 영향 범위(공식 레코드): Spring/Spring Cloud Gateway: 5.0.0 ~ <5.0.4.1, 4.3.0 ~ <4.3.7, 4.0.0 ~ <4.2.11, 5.0.0 ~ <5.0.5 · https://www.cve.org/CVERecord?id=CVE-2026-59427
- **CVE-2026-59433** [Spring] CVSS 7.5 (인벤토리 제품) · Spring Cloud Netflix Eureka Server Credential Leakage via Dashboard
  - 영향 범위(공식 레코드): Spring/Spring Cloud Netflix: 5.0.0 ~ <5.0.3.1, 4.3.0 ~ <4.3.5, 4.0.0 ~ <4.2.6, 3.1.0 ~ <3.1.10, 5.0.0 ~ <5.0.4 · https://www.cve.org/CVERecord?id=CVE-2026-59433
- **CVE-2026-59435** [Spring] CVSS 7.5 (인벤토리 제품) · Spring Cloud Config Server Leaks Backend Git and SVN Credentials via Property Source Names
  - 영향 범위(공식 레코드): Spring/Spring Cloud Config: 5.0.0 ~ <5.0.6.1, 4.3.0 ~ <4.3.6, 4.0.0 ~ <4.2.10, 3.1.0 ~ <3.1.16, 5.0.0 ~ <5.0.7 · https://www.cve.org/CVERecord?id=CVE-2026-59435
- **CVE-2026-59444** [Spring] CVSS 7.5 (인벤토리 제품) · Spring Integration Redis Queue Unsafe Java Deserialization
  - 영향 범위(공식 레코드): Spring/Spring Integration: 7.1.0 ~ <7.1.2.1, 7.0.0 ~ <7.0.7.1, 6.5.0 ~ <6.5.12, 6.4.0 ~ <6.4.14, <5.5.23, 7.1.0 ~ <7.1.3, 7.0.0 ~ <7.0.8 · https://www.cve.org/CVERecord?id=CVE-2026-59444
- **CVE-2026-59330** [Spring] CVSS 7.4 (인벤토리 제품) · WebAuthn Signature Counter Check Fails to Detect Cloned Authenticators
  - 영향 범위(공식 레코드): Spring/Spring Security: 7.1.0 ~ <7.1.2.1, 7.0.0 ~ <7.0.8.1, 7.1.0 ~ <7.1.3, 7.0.0 ~ <7.0.9 · https://www.cve.org/CVERecord?id=CVE-2026-59330
- **CVE-2026-59333** [Spring] CVSS 7.4 (인벤토리 제품) · Spring Security IP Address CIDR Matching Ignores Address Family
  - 영향 범위(공식 레코드): Spring/Spring Security: 7.1.0 ~ <7.1.2.1, 7.1.0 ~ <7.1.3 · https://www.cve.org/CVERecord?id=CVE-2026-59333
- **CVE-2026-59381** [Spring] CVSS 7.1 (인벤토리 제품) · Spring Integration Remote File MGET Local Directory Path Traversal via Server-Controlled Remote Directory
  - 영향 범위(공식 레코드): Spring/Spring Integration: 7.1.0 ~ <7.1.2.1, 7.0.0 ~ <7.0.7.1, 6.5.0 ~ <6.5.12, 6.4.0 ~ <6.4.14, 5.5.0 ~ <5.5.23, 7.1.0 ~ <7.1.3, 7.0.0 ~ <7.0.8 · https://www.cve.org/CVERecord?id=CVE-2026-59381
- **CVE-2026-59416** [Spring] CVSS 7.0 (인벤토리 제품) · Spring Integration FTP SITE chmod Command Injection via Message-Controlled Remote Path
  - 영향 범위(공식 레코드): Spring/Spring Integration: 7.1.0 ~ <7.1.2.1, 7.0.0 ~ <7.0.7.1, 6.5.0 ~ <6.5.12, 6.4.0 ~ <6.4.14, <5.5.23, 7.1.0 ~ <7.1.3, 7.0.0 ~ <7.0.8 · https://www.cve.org/CVERecord?id=CVE-2026-59416

기준 미달(보고 안 함) 제품별 건수: Spring 61

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 832개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 cbb1501 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 0건

### 서비스: alpha-match (0건 · 패키지 1014개 · lock 4개)
전체: 패키지 0개에 권고 0건 · CVSS 7.0 이상 패키지 0개

**새로 생김 (기준 2026-12-02 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (1개)**
- cross-spawn 7.0.6

