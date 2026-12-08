# 보안 수집 요약 — 2026-12-09

수집 시각: 2026-12-09T05:48+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 5개 · 새 KEV 1건 (CVE-2026-145693) · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Sonnet (Opus가 필요한 새 항목 없음)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 5 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### PHP 연도별 공지 (`php-archive`) — 대상: PHP
- 원문: https://www.php.net/archive/{year}.php
- 추가 7줄 / 삭제 0줄 · diff: `runs/2026-12-09/diffs/php-archive.diff` · 전체 텍스트: `state/latest/php-archive.txt`

```text
Balcan PHP 2027
08 Dec 2026
Balcan PHP 2027
Balcan PHP 2027 is a PHP and web technology conference taking place on May 15–16, 2027 in Cristian, near Brașov, Romania.
The first day is dedicated to workshops and the second day to the main conference, with talks on modern PHP, Laravel, Symfony, static analysis, AI integration in web development, SEO, web performance and security.
The Call for Papers is open until February 28, 2027, with 30–45 minute talk proposals welcome.
For tickets, the schedule and more information, visit https://balcanphp.com/.
```

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 6줄 / 삭제 6줄 · diff: `runs/2026-12-09/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| LOW | </security/cve-2026-41698> CVE-2026-41698 | Spring Vault | November 19, 2026 | 7 versions
| MEDIUM | </security/cve-2026-59273> CVE-2026-59273 | Spring Security | November 19, 2026 | 8 versions
| HIGH | </security/cve-2026-59333> CVE-2026-59333 | Spring Security | November 19, 2026 | 2 versions
| LOW | </security/cve-2026-59336> CVE-2026-59336 | Spring AI | November 19, 2026 | 4 versions
| MEDIUM | </security/cve-2026-59342> CVE-2026-59342 | Spring Data MongoDB | November 19, 2026 | 7 versions
| MEDIUM | </security/cve-2026-59350> CVE-2026-59350 | Spring Web Services | November 19, 2026 | 5 versions
```

#### Ruby 뉴스 피드 (`ruby-news`) — 대상: Ruby
- 원문: https://www.ruby-lang.org/en/feeds/news.rss
- 추가 1062줄 / 삭제 1062줄 · diff: `runs/2026-12-09/diffs/ruby-news.diff` · 전체 텍스트: `state/latest/ruby-news.txt`

```text
<item>
<title>Ruby 4.1.0-preview2 Released</title>
<description>
<p>We are pleased to announce the release of Ruby 4.1.0-preview2.
Ruby 4.0 introduces Ractor local GC, Windows support of YJIT, autoload_relative,
and adds many improvements.</p>
<h2 id="ractor-improvements">Ractor improvements</h2>
<p>A lot of work has gone into making Ractors more stable, performant, and usable. These improvements bring Ractor implementation closer to leaving experimental status.</p>
<ul>
<li>
<p>The default GC now runs <strong>per Ractor</strong>: each Ractor collects its own heap
on its own thread without stopping the others, and a stop-the-world
collection only runs when it is really needed (explicit full <code class="language-plaintext highlighter-rouge">GC.start</code>,
shareable-object growth, reclaiming dead Ractors’ heaps). Allocation-heavy
Ractor programs now scale like forked processes.</p>
</li>
<li>
<p>
<code class="language-plaintext highlighter-rouge">GC.start(global: false)</code> can be used when multiple Ractors are running to force
a Ractor-local GC. By default, <code class="language-plaintext highlighter-rouge">GC.start</code> runs a global GC (all Ractors) like
before. This can also be triggered with <code class="language-plaintext highlighter-rouge">GC.start(global: true)</code>. The <code class="language-plaintext highlighter-rouge">global</code>
keyword argument has no effect when a single Ractor is running.</p>
<p>Visible behavior changes:</p>
<ul>
<li>
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 71줄 / 삭제 70줄 · diff: `runs/2026-12-09/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`
- 오늘 처음 본 식별자: CVE-2026-118738, CVE-2026-128145, CVE-2026-133284, CVE-2026-133285, CVE-2026-133286, CVE-2026-133287, CVE-2026-133288, CVE-2026-133290, CVE-2026-133293, CVE-2026-133295, CVE-2026-133296, CVE-2026-133297, CVE-2026-133299, CVE-2026-133301, CVE-2026-133302, CVE-2026-135352, CVE-2026-136567, CVE-2026-136568, CVE-2026-136570, CVE-2026-136572, CVE-2026-136580, CVE-2026-136581, CVE-2026-139922

```text
330 results
Microsoft Security Advisory CVE-2026-118738 | .NET Spoofing Vulnerability
Patch-TuesdaySecurity
dotnet/announcements#549 · Filter by author bribrothers opened on Dec 8, 2026
Microsoft Security Advisory CVE-2026-136567 | NuGet Client Remote Code Execution Vulnerability
.NET 10.0Patch-TuesdaySecurity
dotnet/announcements#548 · Filter by author bribrothers opened on Dec 8, 2026
Microsoft Security Advisory CVE-2026-136581 | ASP.NET Core Denial of Service Vulnerability
.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#547 · Filter by author bribrothers opened on Dec 8, 2026
Microsoft Security Advisory CVE-2026-136580 | ASP.NET Core Denial of Service Vulnerability
.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#546 · Filter by author bribrothers opened on Dec 8, 2026
Microsoft Security Advisory CVE-2026-136572 | ASP.NET Core Denial of Service Vulnerability
.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#545 · Filter by author bribrothers opened on Dec 8, 2026
Microsoft Security Advisory CVE-2026-136568 | ASP.NET Core Denial of Service Vulnerability
.NET 10.0Patch-TuesdaySecurity
dotnet/announcements#544 · Filter by author bribrothers opened on Dec 8, 2026
Microsoft Security Advisory CVE-2026-133302 | ASP.NET Core Denial of Service Vulnerability
.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#543 · Filter by author bribrothers opened on Dec 8, 2026
Microsoft Security Advisory CVE-2026-133299 | ASP.NET Core Denial of Service Vulnerability
.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#542 · Filter by author bribrothers opened on Dec 8, 2026
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 250줄 / 삭제 76줄 · diff: `runs/2026-12-09/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: CVE-2026-54788, GHSA-gpwf-4h98-v82q, RUSTSEC-2026-0659, RUSTSEC-2026-0660

```text
<updated>2026-12-08T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0659: Vulnerability in serde_json</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0659.html</id>
<updated>2026-12-08T12:00:00+00:00</updated>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0659.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0659: Vulnerability in serde_json"/>
<published>2026-12-08T12:00:00+00:00</published>
<summary xml:lang="en">Deserialization of `bool` in a map key can produce non-UTF-8 error message</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/serde_json/RUSTSEC-2026-0659.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/serde_json/RUSTSEC-2026-0659.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0659">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0659
</h1>
<span class="subtitle">
<p>Deserialization of <code>bool</code> in a map key can produce non-UTF-8 error message</p>
</span>
</header>
<dl>
<dt id="reported">Reported</dt>
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-118738** MEDIUM 4.7 · .NET Spoofing Vulnerability · 영향: Microsoft/dotnet-debug: 0.0.710501 ~ <0.0.745403; Microsoft/dotnet-debugger-extensions: 8.0.550103 ~ <10.0.745403; Microsoft/dotnet-dump: 1.0.3-preview5.19228.1 ~ <10.0.745401; Microsoft/dotnet-sos: 1.0.3-preview5.19228.1 ~ <10.0.745401
- **CVE-2026-128145** HIGH 7.5 · .NET Denial of Service Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-133284** HIGH 7.4 · .NET Security Feature Bypass Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-133285** HIGH 7.5 · .NET Denial of Service Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-133286** HIGH 7.5 · .NET Denial of Service Vulnerability · 영향: Microsoft/System.Security.Cryptography.Cose: 1.0.0 ~ <10.0.16
- **CVE-2026-133287** MEDIUM 5.9 · .NET Information Disclosure Vulnerability · 영향: Microsoft/System.Net.Http.WinHttpHandler: 1.0.0 ~ <10.0.16
- **CVE-2026-133288** MEDIUM 5.9 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-133290** HIGH 7.5 · ASP.NET Core Elevation of Privilege Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-133293** HIGH 8.1 · .NET Remote Code Execution Vulnerability · 영향: Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1; Microsoft/Microsoft Visual Studio 2022 version 17.14: 17.14.0 ~ <17.14.46; Microsoft/Microsoft Visual Studio 2026 version 18.11: 18.11.0 ~ <18.11.5; Microsoft/Microsoft Visual Studio 2026 version 18.12: 18.12.0 ~ <18.12.2
- **CVE-2026-133295** MEDIUM 5.3 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/Microsoft.AspNetCore.Grpc.JsonTranscoding: 1.0.0 ~ <10.0.16
- **CVE-2026-133296** LOW 3.7 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-133297** MEDIUM 5.9 · ASP.NET Core Information Disclosure Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-133299** MEDIUM 5.3 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-133301** MEDIUM 5.9 · .NET Security Feature Bypass Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-133302** MEDIUM 5.3 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1; Microsoft/Microsoft Visual Studio 2026 version 18.12: 18.12.0 ~ <18.12.2
- **CVE-2026-135352** CRITICAL 9.8 · Microsoft QUIC Remote Code Execution Vulnerability · 영향: Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1; Microsoft/Microsoft Visual Studio 2022 version 17.14: 17.14.0 ~ <17.14.46; Microsoft/Microsoft Visual Studio 2026 version 18.11: 18.11.0 ~ <18.11.5; Microsoft/Microsoft Visual Studio 2026 version 18.12: 18.12.0 ~ <18.12.2; Microsoft/Windows 11 Version 24H2: 10.0.26100.0 ~ <10.0.26100.10248
- **CVE-2026-136567** HIGH 7.5 · NuGet Client Remote Code Execution Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.116; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.116; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.116
- **CVE-2026-136568** HIGH 7.5 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/Microsoft.Extensions.Validation: 11.0.0-rc.1.26425.128 ~ <10.0.16
- **CVE-2026-136570** HIGH 7.5 · .NET Denial of Service Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-136572** HIGH 7.5 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-136580** HIGH 7.5 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-136581** MEDIUM 6.5 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-139922** HIGH 8.1 · Microsoft QUIC Remote Code Execution Vulnerability · 영향: Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1; Microsoft/Microsoft Visual Studio 2022 version 17.14: 17.14.0 ~ <17.14.46; Microsoft/Microsoft Visual Studio 2026 version 18.11: 18.11.0 ~ <18.11.5; Microsoft/Microsoft Visual Studio 2026 version 18.12: 18.12.0 ~ <18.12.2; Microsoft/Windows 11 Version 24H2: 10.0.26100.0 ~ <10.0.26100.10248
- **CVE-2026-54788** HIGH 7.5 · dd-trace-rs: Unbounded W3C tracestate parsing may lead to DoS · 영향: DataDog/dd-trace-rs: >= 0.1.0, < 0.3.3

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Python security-announce, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.07 · 전체 1815건 · 최근 7일 신규 5건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-07 | CVE-2026-145693 | Microsoft / Exchange Server | - | Unknown | 2026-12-10 |
| 2026-12-04 | CVE-2026-139934 | Microsoft / Azure API Management (APIM) | - | Unknown | 2026-12-07 |
| 2026-12-04 | CVE-2026-80325 | Ping Identity / PingIDM | - | Unknown | 2026-12-07 |
| 2026-12-04 | CVE-2026-80326 | Ping Identity / PingIDM | - | Unknown | 2026-12-07 |
| 2026-12-03 | CVE-2026-87887 | Acronis / Acronis Backup | - | Unknown | 2026-12-17 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-07T20:38:46.486Z ~ 2026-12-08T20:43:43.265Z · 새 CVE 2306건 · 감시 제품 해당 2건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: OpenSSL 1, glibc 1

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

**새로 생김 (기준 2026-12-08 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 1개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- minimatch 11.0.9 → 11.0.10 · 최고 CVSS 3.7 · 권고 1건 · CVE-2026-141514

