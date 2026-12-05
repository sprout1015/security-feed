# 보안 수집 요약 — 2026-12-06

수집 시각: 2026-12-06T05:48+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 4개 · 새 KEV 3건 (CVE-2026-139934, CVE-2026-80325, CVE-2026-80326) · 레이더 대상 CVE 0건 · 라이브러리 새 항목 1건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Opus — 라이브러리 새 항목·새 권고 1건
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 4 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 6줄 / 삭제 6줄 · diff: `runs/2026-12-06/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| LOW | </security/cve-2026-59336> CVE-2026-59336 | Spring AI | November 19, 2026 | 4 versions
| HIGH | </security/cve-2026-59338> CVE-2026-59338 | Spring AI | November 19, 2026 | 4 versions
| LOW | </security/cve-2026-59337> CVE-2026-59337 | Spring AI | November 19, 2026 | 4 versions
| MEDIUM | </security/cve-2026-59353> CVE-2026-59353 | Spring Web Services | November 19, 2026 | 5 versions
| MEDIUM | </security/cve-2026-59364> CVE-2026-59364 | Spring Integration | November 19, 2026 | 7 versions
| MEDIUM | </security/cve-2026-59365> CVE-2026-59365 | Spring Integration | November 19, 2026 | 7 versions
```

#### Go Vulnerability Database (`go-vulndb`) — 대상: Go
- 원문: https://vuln.go.dev/index/vulns.json
- 추가 69줄 / 삭제 34줄 · diff: `runs/2026-12-06/diffs/go-vulndb.diff` · 전체 텍스트: `state/latest/go-vulndb.txt`
- 오늘 처음 본 식별자: CVE-2026-137182, CVE-2026-58262, CVE-2026-59818, CVE-2026-59831, GHSA-3wh4-j44w-pg92, GHSA-8cg3-r6g9-fpg2, GHSA-f9h7-4mmq-vgcq, GHSA-jp3c-6v3g-mpxv, GHSA-vx8c-f5hh-c8pf, GO-2026-7030, GO-2026-7032, GO-2026-7034, GO-2026-7036

```text
"modified": "2026-12-04T21:11:31Z"
"modified": "2026-12-04T21:11:31Z"
"modified": "2026-12-04T21:10:53Z"
"modified": "2026-12-04T21:11:31Z"
"modified": "2026-12-04T21:11:31Z"
"modified": "2026-12-04T21:11:31Z"
"modified": "2026-12-04T21:11:31Z"
"modified": "2026-12-04T21:10:53Z"
"modified": "2026-12-04T21:11:31Z"
"modified": "2026-12-04T21:10:53Z"
"modified": "2026-12-04T21:12:39Z"
"modified": "2026-12-04T21:11:31Z"
"modified": "2026-12-04T21:10:53Z"
"modified": "2026-12-04T21:11:25Z"
"modified": "2026-12-04T21:11:31Z"
"modified": "2026-12-04T21:12:39Z"
"modified": "2026-12-04T21:10:53Z"
"modified": "2026-12-04T21:10:53Z"
"modified": "2026-12-04T21:10:53Z"
"modified": "2026-12-04T21:11:31Z"
"modified": "2026-12-04T21:11:25Z"
"modified": "2026-12-04T21:10:53Z"
"modified": "2026-12-04T21:10:53Z"
"modified": "2026-12-04T21:11:31Z"
"modified": "2026-12-04T21:11:31Z"
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 11줄 / 삭제 11줄 · diff: `runs/2026-12-06/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
Microsoft Security Advisory CVE-2026-109478 - ASP.NET Core Denial of Service Vulnerability
.NET 8.0.NET 9.0Patch-TuesdaySecurity
dotnet/announcements#515 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-114150 - ASP.NET Core Information Disclosure Vulnerability
.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#514 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
November 2026 ASP.NET Core security updates
.NET 8.0.NET 9.0.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#504 · Filter by author bribrothers opened on Nov 10, 2026
Microsoft Security Advisory CVE-2026-114157 - ASP.NET Core Security Feature Bypass Vulnerability
dotnet/announcements#507 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 2497줄 / 삭제 1줄 · diff: `runs/2026-12-06/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: GHSA-2r66-xccj-ch65, GHSA-2w65-gj86-pqc2, GHSA-3w86-2w25-m799, GHSA-52vg-7v39-w5jm, GHSA-5465-gf7f-ghgp, GHSA-5gh2-8r5m-vwxm, GHSA-68w3-gjjh-vrrc, GHSA-6f38-8qp3-g7gf, GHSA-6gh3-x826-qmwh, GHSA-f3r3-8j58-f227, GHSA-fc7q-w4mv-833p, GHSA-grwg-pjfq-cww7, GHSA-gwgc-gc57-mv5f, GHSA-hp5q-cm98-8mcj, GHSA-jhrw-5vg6-wjrr, GHSA-m52w-cccm-qw7c, GHSA-pv4f-cfmc-gph7, GHSA-w2v8-7333-jx5p, GHSA-wpp4-fx5c-2pjv, GHSA-ww46-ggg6-p7m4, RUSTSEC-2026-0629, RUSTSEC-2026-0630, RUSTSEC-2026-0631, RUSTSEC-2026-0632, RUSTSEC-2026-0633, RUSTSEC-2026-0634, RUSTSEC-2026-0635, RUSTSEC-2026-0636, RUSTSEC-2026-0637, RUSTSEC-2026-0638, RUSTSEC-2026-0639, RUSTSEC-2026-0640, RUSTSEC-2026-0641, RUSTSEC-2026-0642, RUSTSEC-2026-0643, RUSTSEC-2026-0644, RUSTSEC-2026-0645, RUSTSEC-2026-0646, RUSTSEC-2026-0647, RUSTSEC-2026-0648

```text
<updated>2026-12-05T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0629: Vulnerability in wasmtime-wasi-http</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0629.html</id>
<updated>2026-12-05T12:00:00+00:00</updated>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0629.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0629: Vulnerability in wasmtime-wasi-http"/>
<published>2026-12-05T12:00:00+00:00</published>
<summary xml:lang="en">wasi-http p2: body writes past Content-Length fail but are still sent</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/wasmtime-wasi-http/RUSTSEC-2026-0629.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/wasmtime-wasi-http/RUSTSEC-2026-0629.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0629">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0629
</h1>
<span class="subtitle">
<p>wasi-http p2: body writes past Content-Length fail but are still sent</p>
</span>
</header>
<dl>
<dt id="reported">Reported</dt>
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-137182** CRITICAL 9.1 · Tinyauth: Nginx authentication bypass via spoofed X-Original-URL header · 영향: tinyauthapp/tinyauth: >= 5.0.5, < 5.2.0
- **CVE-2026-58262** HIGH 7.1 · Klever-Go: PubKeysBitmap padding bits bypass the BLS signature quorum · 영향: klever-io/klever-go: < 1.7.20
- **CVE-2026-59818** MEDIUM 6.5 · etcd: gRPC client listener does not enforce `--client-crl-file` certificate revocation · 영향: etcd-io/etcd: >= 3.6.0-alpha.0, < 3.6.13, < 3.5.32
- **CVE-2026-59831** MEDIUM 4.4 · GitHub CLI `gh codespace jupyter` could allow remote code execution when connecting to a malicious Codespace · 영향: cli/cli: >= 2.10.0, < 2.96.0

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Django Security Archive, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.04 · 전체 1814건 · 최근 7일 신규 6건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-04 | CVE-2026-139934 | Microsoft / Azure API Management (APIM) | - | Unknown | 2026-12-07 |
| 2026-12-04 | CVE-2026-80325 | Ping Identity / PingIDM | - | Unknown | 2026-12-07 |
| 2026-12-04 | CVE-2026-80326 | Ping Identity / PingIDM | - | Unknown | 2026-12-07 |
| 2026-12-03 | CVE-2026-87887 | Acronis / Acronis Backup | - | Unknown | 2026-12-17 |
| 2026-11-30 | CVE-2026-125160 | TYPO3 / TYPO3 CMS | - | Unknown | 2026-12-14 |
| 2026-11-30 | CVE-2026-61500 | Rejetto / HTTP File Server (HFS) | - | Unknown | 2026-12-03 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-04T20:41:12.671Z ~ 2026-12-05T20:38:11.627Z · 새 CVE 643건 · 감시 제품 해당 64건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: Linux kernel 64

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

**새로 생김 (기준 2026-12-05 대비, 1개)** — 루틴은 이것만 새로 판단한다
- minimatch 11.0.9 → 11.0.10 · 최고 CVSS 3.7 · 권고 1건 · CVE-2026-141514

**해결됨 (0개)**
- 없음

