# 보안 수집 요약 — 2026-12-30

수집 시각: 2026-12-30T05:50+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 4개 · 새 KEV 7건 (CVE-2026-161211, CVE-2026-52728, CVE-2020-15175, CVE-2026-149358, CVE-2026-152654) · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Sonnet (Opus가 필요한 새 항목 없음)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 4 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 7줄 / 삭제 7줄 · diff: `runs/2026-12-30/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| HIGH | </security/cve-2026-123882> CVE-2026-123882 | Spring Integration | December 17, 2026 | 9 versions
| MEDIUM | </security/cve-2026-123896> CVE-2026-123896 | Spring Framework | December 17, 2026 | 9 versions
| MEDIUM | </security/cve-2026-123901> CVE-2026-123901 | Spring Cloud Gateway | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59402> CVE-2026-59402 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59458> CVE-2026-59458 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59459> CVE-2026-59459 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59460> CVE-2026-59460 | Spring Authorization Server | December 17, 2026 | 2 versions
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-30/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-29.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 1954줄 / 삭제 769줄 · diff: `runs/2026-12-30/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: CVE-2026-66752, CVE-2026-66753, GHSA-4rfx-jcfc-7v4p, GHSA-5hc2-r3jq-vc45, GHSA-5wm6-g4fr-88x8, GHSA-8rvc-c42h-gjmq, GHSA-8vgq-2rfj-8jwm, GHSA-rv4j-vgr7-jmgj, GHSA-wh3p-r34g-g9cj, GHSA-wwwr-7cx6-j2xj, RUSTSEC-2020-0031, RUSTSEC-2026-0726, RUSTSEC-2026-0727, RUSTSEC-2026-0728, RUSTSEC-2026-0729, RUSTSEC-2026-0730, RUSTSEC-2026-0731, RUSTSEC-2026-0732, RUSTSEC-2026-0733, RUSTSEC-2026-0734, RUSTSEC-2026-0735, RUSTSEC-2026-0736, RUSTSEC-2026-0737, RUSTSEC-2026-0738, RUSTSEC-2026-0739

```text
<?xml version="1.0" encoding="utf-8"?>
<updated>2026-12-29T12:00:00Z</updated>
<link href="https://rustsec.org/feed.xml" rel="self" type="application/atom+xml" />
<link href="https://rustsec.org/" rel="alternate" type="text/html" />
<entry>
<title>RUSTSEC-2026-0730: Vulnerability in tiny_http</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0730.html</id>
<updated>2026-12-29T12:00:00Z</updated>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0730.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0730: Vulnerability in tiny_http" />
<published>2026-12-29T12:00:00Z</published>
<summary xml:lang="en">HTTP request smuggling because the value of `Transfer-Encoding` is ignored</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/tiny_http/RUSTSEC-2026-0730.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/tiny_http/RUSTSEC-2026-0730.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0730">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0730
</h1>
<span class="subtitle">
<p>HTTP request smuggling because the value of <code>Transfer-Encoding</code> is ignored</p>
</span>
```

#### OpenSSL Vulnerabilities (`openssl-vulns`) — 대상: OpenSSL
- 원문: https://openssl-library.org/news/vulnerabilities/
- 추가 223줄 / 삭제 3줄 · diff: `runs/2026-12-30/diffs/openssl-vulns.diff` · 전체 텍스트: `state/latest/openssl-vulns.txt`
- 오늘 처음 본 식별자: CVE-2026-107495, CVE-2026-133887, CVE-2026-136763, CVE-2026-72896

```text
<#CVE-2026-136763>
CVE-2026-136763
Severity
Low
Published at
29 December 2026
Title
Client Certificate Verification Bypass in TLS Renegotiation with GOST Key Exchange
Found by
Areg Gasparyan
Fix developed by
Areg Gasparyan
Affected
from 3.5.0 before 3.5.11
from 3.0.0 before 3.0.25
from 1.1.1 before 1.1.1zl
References
<https://www.cve.org/CVERecord?id=CVE-2026-136763> CVE Record
OpenSSL Advisory
3.5.11 git commit
Issue summary: A server that uses GOST key exchange cipher suites and requests
a client certificate may complete a renegotiation without a CertificateVerify
message, because a flag set during the GOST key exchange is not cleared for
the next handshake.
Impact summary: A client able to perform the GOST key exchange, against a
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-107495** 점수 없음  · CCM Authentication Bypass When AAD Is Split Across Update Calls · 영향: OpenSSL Projects/OpenSSL Library: 4.1.0 ~ <4.1.2, 4.0.0 ~ <4.0.5, 3.5.0 ~ <3.5.11, 3.0.0 ~ <3.0.25, 1.1.1 ~ <1.1.1zl, 1.0.2 ~ <1.0.2zu
- **CVE-2026-133887** MEDIUM 5.9 · NULL Pointer Dereference in RSA X9.31 Signature Verification · 영향: OpenSSL Projects/OpenSSL Library: 4.1.0 ~ <4.1.2, 4.0.0 ~ <4.0.5, 3.5.0 ~ <3.5.11, 3.0.0 ~ <3.0.25, 1.1.1 ~ <1.1.1zl, 1.0.2 ~ <1.0.2zu
- **CVE-2026-136763** 점수 없음  · Client Certificate Verification Bypass in TLS Renegotiation with GOST Key Exchange · 영향: OpenSSL Projects/OpenSSL Library: 3.5.0 ~ <3.5.11, 3.0.0 ~ <3.0.25, 1.1.1 ~ <1.1.1zl
- **CVE-2026-66752** MEDIUM 6.3 · tiny-http 0.12.0 HTTP Request Smuggling via Transfer-Encoding Handling · 영향: tiny-http/tiny-http: <=0.12.0
- **CVE-2026-66753** MEDIUM 6.3 · tiny-http 0.12.0 HTTP Response Splitting via Header Injection · 영향: tiny-http/tiny-http: <=0.12.0
- **CVE-2026-72896** 점수 없음  · Nonce Truncation in Provider CCM Ciphers After Post-Key Parameter Changes · 영향: OpenSSL Projects/OpenSSL Library: 4.1.0 ~ <4.1.2, 4.0.0 ~ <4.0.5, 3.5.0 ~ <3.5.11, 3.0.0 ~ <3.0.25

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.29 · 전체 1874건 · 최근 7일 신규 11건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-29 | CVE-2026-161211 | Validator / Nu.Validator | - | Unknown | 2027-01-01 |
| 2026-12-29 | CVE-2026-52728 | pluginsGLPI / GenericObject | - | Unknown | 2027-01-01 |
| 2026-12-29 | CVE-2020-15175 | GLPI Project / Teclib / GLPI | - | Unknown | 2027-01-01 |
| 2026-12-29 | CVE-2026-149358 | CAREL / boss Supervisors | - | Unknown | 2027-01-01 |
| 2026-12-28 | CVE-2026-152654 | SonicWall / SMA1000 Appliances | - | Unknown | 2026-12-31 |
| 2026-12-28 | CVE-2026-139968 | Six Apart / Movable Type | - | Unknown | 2026-12-31 |
| 2026-12-28 | CVE-2026-155261 | Rocket Software / Rocket Terminal Emulator | - | Unknown | 2026-12-31 |
| 2026-12-23 | CVE-2026-156442 | Quantum / CatDV | - | Unknown | 2026-12-26 |
| 2026-12-23 | CVE-2026-156441 | Quantum / CatDV | - | Unknown | 2026-12-26 |
| 2026-12-23 | CVE-2026-125615 | Six Apart / Movable Type | - | Unknown | 2026-12-26 |
| 2026-12-23 | CVE-2026-144980 | Six Apart / Movable Type | - | Unknown | 2026-12-26 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-28T20:42:49.181Z ~ 2026-12-29T20:44:21.650Z · 새 CVE 901건 · 감시 제품 해당 322건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: Linux kernel 307, OpenSSH 11, OpenSSL 4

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

**새로 생김 (기준 2026-12-29 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 1개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- es-toolkit 1.43.0 → 1.53.1 · 최고 CVSS 8.1 · 권고 1건 · CVE-2026-144776

