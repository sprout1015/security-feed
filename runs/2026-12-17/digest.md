# 보안 수집 요약 — 2026-12-17

수집 시각: 2026-12-17T05:49+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 11개 · 새 KEV 23건 (CVE-2022-32793, CVE-2022-26771, CVE-2024-3157, CVE-2026-120017, CVE-2025-29927) · 레이더 대상 CVE 1건 · 라이브러리 새 항목 2건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Opus — 라이브러리 새 항목·새 권고 2건; 레이더 기준 통과 CVE: CVE-2026-149818; 인벤토리 제품 새 KEV: CVE-2025-29927 (Vercel Next.js); oracle-alerts: 식별자 없는 새 줄 3개(새 공지인지 판단 필요); oracle-rss: 식별자 없는 새 줄 10개(새 공지인지 판단 필요); nextjs-ghsa: 새 식별자 GHSA-4f2j-f7g9-g3gf, GHSA-7v27-pfr2-q832, GHSA-8887-pcm3-cj28, GHSA-88fg-wmqf-r2vf, GHSA-ccxq-p9j9-rxm5
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 11 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Oracle Security Alerts (`oracle-alerts`) — 대상: Oracle Java SE, GraalVM
- 원문: https://www.oracle.com/security-alerts/
- 추가 3줄 / 삭제 3줄 · diff: `runs/2026-12-17/diffs/oracle-alerts.diff` · 전체 텍스트: `state/latest/oracle-alerts.txt`

```text
16 June 2027
| </security-alerts/cspudec2026.html> Critical Security Patch Update - December 2026
| Rev 1, 15 December 2026
```

#### Oracle Security Alerts RSS (`oracle-rss`) — 대상: Oracle Java SE, GraalVM
- 원문: https://www.oracle.com/ocom/groups/public/@otn/documents/webcontent/rss-otn-sec.xml
- 추가 10줄 / 삭제 2줄 · diff: `runs/2026-12-17/diffs/oracle-rss.diff` · 전체 텍스트: `state/latest/oracle-rss.txt`

```text
<pubDate>Tue, 15 Dec 2026 13:00:00 -0700</pubDate>
<lastBuildDate>Tue, 15 Dec 2026 13:00:00 -0700</lastBuildDate>
<item>
<title>Oracle Critical Security Patch Update Advisory - December 2026
</title>
<link>https://www.oracle.com/security-alerts/cspunov2026.html
</link>
<pubDate>Tue, 15 Dec 2026 13:00:00 -0700</pubDate>
<guid isPermaLink="false">CSPUDec2026</guid>
</item>
```

#### PHP 연도별 공지 (`php-archive`) — 대상: PHP
- 원문: https://www.php.net/archive/{year}.php
- 추가 15줄 / 삭제 1줄 · diff: `runs/2026-12-17/diffs/php-archive.diff` · 전체 텍스트: `state/latest/php-archive.txt`

```text
Upcoming Critical PHP Security Release
16 Dec 2026
SecurityUpcoming Critical PHP Security Release
The PHP security team announces upcoming security releases
scheduled for Thursday, 17 December 2026, between 14:00 and
14:30 UTC.
These releases are part of PHP’s regular four-week release cycle
and will address security vulnerabilities affecting all supported
PHP versions. The highest severity is CRITICAL.
The issues rated CRITICAL require either non-default configuration
or uncommon setups.
Users are strongly encouraged to prepare to upgrade promptly once
the releases become available. Technical details and fixed version
numbers will be published alongside the releases.
Thank you for helping us keep PHP secure.
```

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 9줄 / 삭제 9줄 · diff: `runs/2026-12-17/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| HIGH | </security/cve-2026-123886> CVE-2026-123886 | Spring Data Elasticsearch | November 19, 2026 | 2 versions
| HIGH | </security/cve-2026-59331> CVE-2026-59331 | Spring Security | November 19, 2026 | 8 versions
| HIGH | </security/cve-2026-59333> CVE-2026-59333 | Spring Security | November 19, 2026 | 2 versions
| LOW | </security/cve-2026-59336> CVE-2026-59336 | Spring AI | November 19, 2026 | 4 versions
| LOW | </security/cve-2026-59337> CVE-2026-59337 | Spring AI | November 19, 2026 | 4 versions
| HIGH | </security/cve-2026-59338> CVE-2026-59338 | Spring AI | November 19, 2026 | 4 versions
| HIGH | </security/cve-2026-59339> CVE-2026-59339 | Spring AI | November 19, 2026 | 4 versions
| MEDIUM | </security/cve-2026-59340> CVE-2026-59340 | Spring AI | November 19, 2026 | 4 versions
| HIGH | </security/cve-2026-59345> CVE-2026-59345 | Spring AI | November 19, 2026 | 4 versions
```

#### Apache Tomcat 9 Security (`tomcat-9`) — 대상: Apache Tomcat 9
- 원문: https://tomcat.apache.org/security-9.html
- 추가 182줄 / 삭제 1줄 · diff: `runs/2026-12-17/diffs/tomcat-9.diff` · 전체 텍스트: `state/latest/tomcat-9.txt`
- 오늘 처음 본 식별자: CVE-2026-118580, CVE-2026-132614, CVE-2026-133868, CVE-2026-135103, CVE-2026-135281, CVE-2026-135329, CVE-2026-135902, CVE-2026-136450, CVE-2026-136767, CVE-2026-136824, CVE-2026-136989, CVE-2026-137115, CVE-2026-137599, CVE-2026-137918, CVE-2026-138046, CVE-2026-140028, CVE-2026-94232

```text
2026-12-08 Fixed in Apache Tomcat 9.0.125
Important: TLS-mode cluster accepts unauthenticated channel
messages over UDP
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-140028> CVE-2026-140028
Improper enforcement of message integrity during transmission in a
communication channel vulnerability allowed unencrypted cluster messages
to be processed when TLS encryption and multicast membership was
configured.
This was fixed with commits
80635b12.
This issue was reported to the Tomcat security team on 18 November 2026.
The issue was made public on 15 December 2026.
Affects: 9.0.124
Low: Trailing slash on WebDAV PUT/DELETE/PROPPATCH bypasses
exact-path and extension constraints
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-138046> CVE-2026-138046
Authentication bypass using an alternate path or channel vulnerability
processing requests with a trailing slash on WebDAV PUT/DELETE/PROPPATCH
bypasses exact-path and extension constraints.
This was fixed with commits
052a763b.
This issue was reported to the Tomcat security team on 18 November 2026.
The issue was made public on 15 December 2026.
Affects: 9.0.97 to 9.0.124
Important: HTTP/2 streams reset while queued for execution are
```

#### Apache Tomcat 10 Security (`tomcat-10`) — 대상: Apache Tomcat 10
- 원문: https://tomcat.apache.org/security-10.html
- 추가 182줄 / 삭제 1줄 · diff: `runs/2026-12-17/diffs/tomcat-10.diff` · 전체 텍스트: `state/latest/tomcat-10.txt`
- 오늘 처음 본 식별자: CVE-2026-118580, CVE-2026-132614, CVE-2026-133868, CVE-2026-135103, CVE-2026-135281, CVE-2026-135329, CVE-2026-135902, CVE-2026-136450, CVE-2026-136767, CVE-2026-136824, CVE-2026-136989, CVE-2026-137115, CVE-2026-137599, CVE-2026-137918, CVE-2026-138046, CVE-2026-140028, CVE-2026-94232

```text
2026-12-09 Fixed in Apache Tomcat 10.1.63
Important: TLS-mode cluster accepts unauthenticated channel
messages over UDP
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-140028> CVE-2026-140028
Improper enforcement of message integrity during transmission in a
communication channel vulnerability allowed unencrypted cluster messages
to be processed when TLS encryption and multicast membership was
configured.
This was fixed with commits
7dd1e591.
This issue was reported to the Tomcat security team on 18 November 2026.
The issue was made public on 15 December 2026.
Affects: 10.1.62
Low: Trailing slash on WebDAV PUT/DELETE/PROPPATCH bypasses
exact-path and extension constraints
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-138046> CVE-2026-138046
Authentication bypass using an alternate path or channel vulnerability
processing requests with a trailing slash on WebDAV PUT/DELETE/PROPPATCH
bypasses exact-path and extension constraints.
This was fixed with commits
f4337148.
This issue was reported to the Tomcat security team on 18 November 2026.
The issue was made public on 15 December 2026.
Affects: 10.1.32 to 10.1.62
Important: HTTP/2 streams reset while queued for execution are
```

#### Apache Tomcat 11 Security (`tomcat-11`) — 대상: Apache Tomcat 11
- 원문: https://tomcat.apache.org/security-11.html
- 추가 182줄 / 삭제 1줄 · diff: `runs/2026-12-17/diffs/tomcat-11.diff` · 전체 텍스트: `state/latest/tomcat-11.txt`
- 오늘 처음 본 식별자: CVE-2026-118580, CVE-2026-132614, CVE-2026-133868, CVE-2026-135103, CVE-2026-135281, CVE-2026-135329, CVE-2026-135902, CVE-2026-136450, CVE-2026-136767, CVE-2026-136824, CVE-2026-136989, CVE-2026-137115, CVE-2026-137599, CVE-2026-137918, CVE-2026-138046, CVE-2026-140028, CVE-2026-94232

```text
2026-12-08 Fixed in Apache Tomcat 11.0.30
Important: TLS-mode cluster accepts unauthenticated channel
messages over UDP
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-140028> CVE-2026-140028
Improper enforcement of message integrity during transmission in a
communication channel vulnerability allowed unencrypted cluster messages
to be processed when TLS encryption and multicast membership was
configured.
This was fixed with commits
731cc094.
This issue was reported to the Tomcat security team on 18 November 2026.
The issue was made public on 15 December 2026.
Affects: 11.0.28 to 11.0.29
Low: Trailing slash on WebDAV PUT/DELETE/PROPPATCH bypasses
exact-path and extension constraints
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-138046> CVE-2026-138046
Authentication bypass using an alternate path or channel vulnerability
processing requests with a trailing slash on WebDAV PUT/DELETE/PROPPATCH
bypasses exact-path and extension constraints.
This was fixed with commits
bbd720bd.
This issue was reported to the Tomcat security team on 18 November 2026.
The issue was made public on 15 December 2026.
Affects: 11.0.1 to 11.0.29
Important: HTTP/2 streams reset while queued for execution are
```

#### Symfony Security Advisories (`symfony-advisories`) — 대상: Symfony, Twig
- 원문: https://symfony.com/blog/category/security-advisories
- 추가 50줄 / 삭제 49줄 · diff: `runs/2026-12-17/diffs/symfony-advisories.diff` · 전체 텍스트: `state/latest/symfony-advisories.txt`
- 오늘 처음 본 식별자: CVE-2026-152710, CVE-2026-152718, CVE-2026-152723, CVE-2026-152724, CVE-2026-152725, CVE-2026-152729, CVE-2026-152730, CVE-2026-152731, CVE-2026-152732, CVE-2026-153407, CVE-2026-55878

```text
Found a security issue?
Send the details to security [at] symfony.com and don't disclose it publicly
until we publish a fix. Learn </doc/current/contributing/code/security.html> how we handle security issues.
Get notified by email
Manage your notification preferences
to receive an email as soon as a security release is published.
GitHub organizations.
CVE-2026-153407 Information Disclosure in symfony/ux-live-component via the Fingerprint of Child Components
Information Disclosure in symfony/ux-live-component via the Fingerprint of Child Components
December 16, 2026
#Symfony UX
CVE-2026-152732 XSS in symfony/ux-icons via data-* Attributes That Start Stimulus Controllers: Incomplete Fix for CVE-2026-55877
XSS in symfony/ux-icons via data-* Attributes That Start Stimulus Controllers: Incomplete Fix for CVE-2026-55877
December 16, 2026
#Symfony UX
CVE-2026-152730 XSS in symfony/ux-icons via Non-SVG Elements That Pages Turn Into HTML: Incomplete Fix for CVE-2026-55877
XSS in symfony/ux-icons via Non-SVG Elements That Pages Turn Into HTML: Incomplete Fix for CVE-2026-55877
December 16, 2026
#Symfony UX
CVE-2026-152729 XSS in symfony/ux-icons via DTD Entities That Hide JavaScript URLs: Incomplete Fix for CVE-2026-55877
XSS in symfony/ux-icons via DTD Entities That Hide JavaScript URLs: Incomplete Fix for CVE-2026-55877
December 16, 2026
#Symfony UX
CVE-2026-152731 XSS in symfony/ux-icons via a NUL Byte in Iconify Icon Bodies: Incomplete Fix for CVE-2026-55877
XSS in symfony/ux-icons via a NUL Byte in Iconify Icon Bodies: Incomplete Fix for CVE-2026-55877
```

#### Next.js 보안 권고 (`nextjs-ghsa`) — 대상: Next.js
- 원문: https://github.com/vercel/next.js/security/advisories
- 추가 304줄 / 삭제 763줄 · diff: `runs/2026-12-17/diffs/nextjs-ghsa.diff` · 전체 텍스트: `state/latest/nextjs-ghsa.txt`
- 오늘 처음 본 식별자: GHSA-4f2j-f7g9-g3gf, GHSA-7v27-pfr2-q832, GHSA-8887-pcm3-cj28, GHSA-88fg-wmqf-r2vf, GHSA-ccxq-p9j9-rxm5, GHSA-rq6j-fh97-5944, GHSA-v3w4-h9c5-whmh, GHSA-v7pf-f7p7-pj9g

```text
{
"cve_id": null,
"cvss": {
"score": null,
"vector_string": null
},
"cwe_ids": [
"CWE-295"
],
"description": "## Impact\r\n\r\nNext.js applications using `next/font/google` with Turbopack may be affected by continued trust in compromised eMudhra certificate authorities during development or production builds.\r\n\r\nAn attacker able to intercept outbound font requests and present a certificate accepted for the requested hostname could replace downloaded stylesheets or font files. Modified CSS may be included in the application’s generated output and affect users after deployment. A modified stylesheet can also cause the build process to request attacker-chosen URLs, including internal endpoints reachable from the build environment.\r\n\r\n## Workaround \r\n\r\nReplace `next/font/google` usage with `next/font/local` and trusted, locally stored font files if you cannot upgrade.",
"ghsa_id": "GHSA-ccxq-p9j9-rxm5",
"html_url": "https://github.com/vercel/next.js/security/advisories/GHSA-ccxq-p9j9-rxm5",
"published_at": "2026-12-15T21:24:17Z",
"severity": "medium",
"summary": "Turbopack font fetching trusts compromised certificate authorities",
"updated_at": "2026-12-15T21:24:17Z",
"vulnerabilities": [
{
"package": {
"ecosystem": "npm",
"name": "next"
},
"patched_versions": "16.5.2",
"vulnerable_functions": [],
"vulnerable_version_range": ">= 16.0.0, <= 16.5.1"
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-17/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-16.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 142줄 / 삭제 252줄 · diff: `runs/2026-12-17/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: GHSA-qm6h-6xvj-x26r, RUSTSEC-2026-0682

```text
<updated>2026-12-15T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0682: Vulnerability in fips204</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0682.html</id>
<updated>2026-12-15T12:00:00+00:00</updated>
<category term="denial-of-service"/>
<category term="crypto-failure"/>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0682.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0682: Vulnerability in fips204"/>
<published>2026-12-15T12:00:00+00:00</published>
<summary xml:lang="en">Possible 32-bit overflow in ML-DSA verification; no triggering input known</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/fips204/RUSTSEC-2026-0682.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/fips204/RUSTSEC-2026-0682.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0682">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0682
</h1>
<span class="subtitle">
<p>Possible 32-bit overflow in ML-DSA verification; no triggering input known</p>
</span>
</header>
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-118580** 점수 없음  · Apache Tomcat: LockOutRealm bypass via leading and/or trailing space · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M1 ~ <=11.0.29, 10.1.0-M1 ~ <=10.1.62, 9.0.0.M1 ~ <=9.0.124, 8.5.0 ~ <=8.5.100, 7.0.0 ~ <=7.0.109
- **CVE-2026-132614** 점수 없음  · Apache Tomcat: HTTP/2 sendfile write timeout leaves the connection open · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M1 ~ <=11.0.29, 10.1.0-M1 ~ <=10.1.62, 9.0.19 ~ <=9.0.124
- **CVE-2026-133868** 점수 없음  · Apache Tomcat: HTTP/2 stream error during async processing leaks the StreamProcessor leading to DoS · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M26 ~ <=11.0.29, 10.1.30 ~ <=10.1.62, 9.0.95 ~ <=9.0.124
- **CVE-2026-135103** HIGH 7.5 · Apache Tomcat: No timeout while waiting for h2c connection preface leads to DoS · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M1 ~ <=11.0.29, 10.1.0-M1 ~ <=10.1.62, 9.0.20 ~ <=9.0.124
- **CVE-2026-135281** 점수 없음  · Apache Tomcat: AJP response mix-up · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M1 ~ <=11.0.29, 10.1.0-M1 ~ <=10.1.62, 9.0.0.M1 ~ <=9.0.124, 8.5.0 ~ <=8.5.100
- **CVE-2026-135329** 점수 없음  · Apache Tomcat: AJP request smuggling · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M1 ~ <=11.0.29, 10.1.0-M1 ~ <=10.1.62, 9.0.0.M1 ~ <=9.0.124, 8.5.0 ~ <=8.5.100, 7.0.55 ~ <=7.0.109
- **CVE-2026-135902** 점수 없음  · Apache Tomcat: Remote*Valve invalidAuthenticationWhenDeny no longer triggers authentication · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M1 ~ <=11.0.29, 10.1.0-M5 ~ <=10.1.62, 8.5.71 ~ <=8.5.100, 9.0.0.M1 ~ <=9.0.124
- **CVE-2026-136450** HIGH 7.5 · Apache Tomcat: WebDAV special paths not fully protected for COPY or MOVE · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M1 ~ <=11.0.29, 10.1.0-M1 ~ <=10.1.62, 9.0.0.M1 ~ <=9.0.124, 8.5.0 ~ <=8.5.100, 7.0.0 ~ <=7.0.109
- **CVE-2026-136767** 점수 없음  · Apache Tomcat: HTTP request smuggling due to processing of bare LF · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M20 ~ <=11.0.29, 10.1.24 ~ <=10.1.62, 9.0.89 ~ <=9.0.124
- **CVE-2026-136824** 점수 없음  · Apache Tomcat: WebSocket permessage-deflate LZ77 window de-sync · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M1 ~ <=11.0.29, 10.1.0-M1 ~ <=10.1.62, 9.0.0.M1 ~ <=9.0.124, 8.5.0 ~ <=8.5.100, 7.0.56 ~ <=7.0.109
- **CVE-2026-136989** 점수 없음  · Apache Tomcat: HTTP/2 stream close during async processing can lead to request/response mix-up · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M23 ~ <=11.0.29, 10.1.27 ~ <=10.1.62, 9.0.92 ~ <=9.0.124
- **CVE-2026-137115** 점수 없음  · Apache Tomcat: AsyncContext.dispatch() connection leak · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M1 ~ <=11.0.29, 10.1.0-M1 ~ <=10.1.62, 9.0.0.M22 ~ <=9.0.124, 8.5.16 ~ <=8.5.100, 7.0.0 ~ <=7.0.109
- **CVE-2026-137599** 점수 없음  · Apache Tomcat: Context path normalization cubic CPU consumption · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M1 ~ <=11.0.29, 10.1.0-M1 ~ <=10.1.62, 9.0.0.M1 ~ <=9.0.124, 8.5.0 ~ <=8.5.100, 7.0.58 ~ <=7.0.109
- **CVE-2026-137918** 점수 없음  · Apache Tomcat: HTTP/2 streams reset while queued for execution are never dequeued · 영향: Apache Software Foundation/Apache Tomcat: 11.0.0-M1 ~ <=11.0.29, 10.1.0-M1 ~ <=10.1.62, 9.0.0-M14 ~ <=9.0.124, 8.5.9 ~ <=8.5.100
- **CVE-2026-138046** 점수 없음  · Apache Tomcat: Trailing slash on WebDAV PUT/DELETE/PROPPATCH bypasses exact-path and extension constraints · 영향: Apache Software Foundation/Apache Tomcat: 11.0.1 ~ <=11.0.29, 10.1.32 ~ <=10.1.62, 9.0.97 ~ <=9.0.124
- **CVE-2026-140028** 점수 없음  · Apache Tomcat: TLS-mode cluster accepts unauthenticated channel messages over UDP · 영향: Apache Software Foundation/Apache Tomcat: 11.0.28 ~ <=11.0.29, 10.1.62, 9.0.124
- **CVE-2026-152710** LOW 2.3 · Bypass of Field Size and Type Limits in symfony/ux-upload via Live Upload Targets · 영향: Symfony/symfony/ux-upload: 3.8.0 ~ <3.9.1
- **CVE-2026-152718** LOW 1.8 · File Write Outside the Project in symfony/ux-toolkit via Existing Symbolic Links: Incomplete Fix for CVE-2026-55878 · 영향: Symfony/symfony/ux-toolkit: 2.32.0 ~ <2.36.5, 3.0.0 ~ <3.9.1
- **CVE-2026-152723** HIGH 7.2 · Signature Bypass in symfony/ux-upload via a NUL Byte in Upload Tokens · 영향: Symfony/symfony/ux-upload: 3.8.0 ~ <3.9.1
- **CVE-2026-152724** LOW 2.3 · Storage Exhaustion in symfony/ux-upload via Failed Completions That Keep the Assembled File · 영향: Symfony/symfony/ux-upload: 3.8.0 ~ <3.9.1
- **CVE-2026-152725** LOW 2.3 · Temporary Directory Exhaustion in symfony/ux-upload via the Same Upload Submitted Many Times in One Form · 영향: Symfony/symfony/ux-upload: 3.8.0 ~ <3.9.1
- **CVE-2026-152729** MEDIUM 5.1 · XSS in symfony/ux-icons via DTD Entities That Hide JavaScript URLs: Incomplete Fix for CVE-2026-55877 · 영향: Symfony/symfony/ux-icons: 2.36.1 ~ <2.36.5, 3.2.0 ~ <3.9.1
- **CVE-2026-152730** LOW 2.3 · XSS in symfony/ux-icons via Non-SVG Elements That Pages Turn Into HTML: Incomplete Fix for CVE-2026-55877 · 영향: Symfony/symfony/ux-icons: 2.36.1 ~ <2.36.5, 3.2.0 ~ <3.9.1
- **CVE-2026-152731** MEDIUM 5.3 · XSS in symfony/ux-icons via a NUL Byte in Iconify Icon Bodies: Incomplete Fix for CVE-2026-55877 · 영향: Symfony/symfony/ux-icons: 2.36.1 ~ <2.36.5, 3.2.0 ~ <3.9.1
- **CVE-2026-152732** MEDIUM 5.3 · XSS in symfony/ux-icons via data-* Attributes That Start Stimulus Controllers: Incomplete Fix for CVE-2026-55877 · 영향: Symfony/symfony/ux-icons: 2.36.1 ~ <2.36.5, 3.2.0 ~ <3.9.1
- **CVE-2026-153407** MEDIUM 6.3 · Information Disclosure in symfony/ux-live-component via the Fingerprint of Child Components · 영향: Symfony/symfony/ux-live-component: 2.5.0 ~ <2.36.5, 3.0.0 ~ <3.9.1
- **CVE-2026-55878** HIGH 7.8 · Symfony: Path Traversal in symfony/ux-toolkit Allows Arbitrary File Write and Read via Crafted Recipe Manifest · 영향: symfony/ux: >= 2.32.0, < 2.36.1, >= 3.0.0, < 3.2.0
- **CVE-2026-94232** 점수 없음  · Apache Tomcat: Absolute domain name bypass of strict SNI validation · 영향: Apache Software Foundation/Apache Tomcat: 11.0.25 ~ <=11.0.29, 10.1.58 ~ <=10.1.62, 9.0.121 ~ <=9.0.124

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.16 · 전체 1849건 · 최근 7일 신규 28건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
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
| 2026-12-15 | CVE-2026-142119 | ONLYOFFICE / Workspace | - | Unknown | 2026-12-18 |
| 2026-12-15 | CVE-2026-123903 | Broadcom / VMware vCenter Server | - | Unknown | 2026-12-18 |
| 2026-12-11 | CVE-2026-140097 | Vite / Vite | - | Unknown | 2026-12-14 |
| 2026-12-10 | CVE-2026-136858 | JetBrains / TeamCity | - | Unknown | 2026-12-13 |
| 2026-12-10 | CVE-2026-147577 | Fortinet / FortiAnalyzer and FortiManager | - | Unknown | 2026-12-13 |
| 2026-12-10 | CVE-2026-0342 | Palo Alto Networks / PAN-OS | - | Unknown | 2026-12-24 |
| 2026-12-10 | CVE-2026-105519 | Microsoft / Windows | - | Unknown | 2026-12-13 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-15T14:59:19.428Z ~ 2026-12-16T20:44:09.134Z · 새 CVE 1672건 · 감시 제품 해당 333건 · 기준 통과 1건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

### 인벤토리 제품

- **CVE-2026-149818** [gRPC] CVSS 9.2 · Remote Code Execution and Denial of Service in gRPC Python (grpcio) AsyncIO Server
  - 영향 범위(공식 레코드): Google/gRPC Python (grpcio): 1.84.0 ~ <1.84.5, 1.85.0 ~ <1.85.5, 1.86.0 ~ <1.86.1 · https://www.cve.org/CVERecord?id=CVE-2026-149818

기준 미달(보고 안 함) 제품별 건수: Linux kernel 312, Apache Tomcat 17, 컨테이너 런타임 3

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 832개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 cbb1501 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 3건

### 서비스: alpha-match (3건 · 패키지 1014개 · lock 4개)
전체: 패키지 3개에 권고 3건 · CVSS 7.0 이상 패키지 0개

**새로 생김 (기준 2026-12-16 대비, 2개)** — 루틴은 이것만 새로 판단한다
- semver 6.3.1 → 6.3.2 · 최고 CVSS 6.2 · 권고 1건 · CVE-2026-137201
- semver 7.7.3 → 7.8.6 · 최고 CVSS 6.2 · 권고 1건 · CVE-2026-137201

**해결됨 (0개)**
- 없음

**기존 미조치 1개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- minimatch 11.0.9 → 11.0.10 · 최고 CVSS 3.7 · 권고 1건 · CVE-2026-141514

