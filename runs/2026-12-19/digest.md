# 보안 수집 요약 — 2026-12-19

수집 시각: 2026-12-19T05:29+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 4개 · 새 KEV 1건 (CVE-2026-133146) · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Opus — spring-security: CVE-2026-123887 (Micrometer) — 사용 중: micrometer-commons, micrometer-core, micrometer-observation; spring-security: CVE-2026-123889 (Spring Framework) — 사용 중: spring-aop, spring-beans, spring-context; spring-security: CVE-2026-123896 (Spring Framework) — 사용 중: spring-aop, spring-beans, spring-context; spring-security: CVE-2026-123897 (Spring Framework) — 사용 중: spring-aop, spring-beans, spring-context; spring-security: CVE-2026-59451 (Spring Framework) — 사용 중: spring-aop, spring-beans, spring-context; nextjs-ghsa: 새 식별자 CVE-2026-154807, CVE-2026-154808, CVE-2026-154809, CVE-2026-154810
- Opus로 보내지 않은 근거: spring-security: CVE-2026-123882 (Spring Integration) — 의존성 목록에 없음; spring-security: CVE-2026-123883 (Spring Cloud Commons) — 의존성 목록에 없음; spring-security: CVE-2026-123884 (Spring AI) — 의존성 목록에 없음; spring-security: CVE-2026-123888 (Spring AI) — 의존성 목록에 없음; spring-security: CVE-2026-123901 (Spring Cloud Gateway) — 의존성 목록에 없음; spring-security: CVE-2026-59402 (Spring Security) — 의존성 목록에 없음; spring-security: CVE-2026-59420 (Spring Authorization Server) — 의존성 목록에 없음; spring-security: CVE-2026-59421 (Spring Security) — 의존성 목록에 없음; spring-security: CVE-2026-59422 (Spring Authorization Server) — 의존성 목록에 없음; spring-security: CVE-2026-59423 (Spring Security) — 의존성 목록에 없음; spring-security: CVE-2026-59424 (Spring Authorization Server) — 의존성 목록에 없음; spring-security: CVE-2026-59447 (Spring Cloud Config) — 의존성 목록에 없음; spring-security: CVE-2026-59448 (Spring Security) — 의존성 목록에 없음; spring-security: CVE-2026-59449 (Spring Authorization Server) — 의존성 목록에 없음; spring-security: CVE-2026-59453 (Spring Cloud Config) — 의존성 목록에 없음; spring-security: CVE-2026-59455 (Spring LDAP) — 의존성 목록에 없음; spring-security: CVE-2026-59456 (Spring LDAP) — 의존성 목록에 없음; spring-security: CVE-2026-59458 (Spring Security) — 의존성 목록에 없음; spring-security: CVE-2026-59459 (Spring Security) — 의존성 목록에 없음; spring-security: CVE-2026-59460 (Spring Authorization Server) — 의존성 목록에 없음

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 4 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 25줄 / 삭제 25줄 · diff: `runs/2026-12-19/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`
- 오늘 처음 본 식별자: CVE-2026-123882, CVE-2026-123883, CVE-2026-123884, CVE-2026-123887, CVE-2026-123888, CVE-2026-123889, CVE-2026-123896, CVE-2026-123897, CVE-2026-123901, CVE-2026-59402, CVE-2026-59420, CVE-2026-59421, CVE-2026-59422, CVE-2026-59423, CVE-2026-59424, CVE-2026-59447, CVE-2026-59448, CVE-2026-59449, CVE-2026-59451, CVE-2026-59453, CVE-2026-59455, CVE-2026-59456, CVE-2026-59458, CVE-2026-59459, CVE-2026-59460

```text
| HIGH | </security/cve-2026-123882> CVE-2026-123882 | Spring Integration | December 17, 2026 | 9 versions
| HIGH | </security/cve-2026-123883> CVE-2026-123883 | Spring Cloud Commons | December 17, 2026 | 7 versions
| MEDIUM | </security/cve-2026-123884> CVE-2026-123884 | Spring AI | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-123888> CVE-2026-123888 | Spring AI | December 17, 2026 | 4 versions
| LOW | </security/cve-2026-123887> CVE-2026-123887 | Micrometer | December 17, 2026 | 7 versions
| MEDIUM | </security/cve-2026-123889> CVE-2026-123889 | Spring Framework | December 17, 2026 | 9 versions
| MEDIUM | </security/cve-2026-123896> CVE-2026-123896 | Spring Framework | December 17, 2026 | 9 versions
| HIGH | </security/cve-2026-123897> CVE-2026-123897 | Spring Framework | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-123901> CVE-2026-123901 | Spring Cloud Gateway | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59402> CVE-2026-59402 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59420> CVE-2026-59420 | Spring Authorization Server | December 17, 2026 | 2 versions
| MEDIUM | </security/cve-2026-59421> CVE-2026-59421 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59422> CVE-2026-59422 | Spring Authorization Server | December 17, 2026 | 2 versions
| MEDIUM | </security/cve-2026-59423> CVE-2026-59423 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59424> CVE-2026-59424 | Spring Authorization Server | December 17, 2026 | 2 versions
| MEDIUM | </security/cve-2026-59447> CVE-2026-59447 | Spring Cloud Config | December 17, 2026 | 7 versions
| LOW | </security/cve-2026-59448> CVE-2026-59448 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59451> CVE-2026-59451 | Spring Framework | December 17, 2026 | 9 versions
| LOW | </security/cve-2026-59449> CVE-2026-59449 | Spring Authorization Server | December 17, 2026 | 2 versions
| MEDIUM | </security/cve-2026-59453> CVE-2026-59453 | Spring Cloud Config | December 17, 2026 | 7 versions
| CRITICAL | </security/cve-2026-59455> CVE-2026-59455 | Spring LDAP | December 17, 2026 | 9 versions
| MEDIUM | </security/cve-2026-59456> CVE-2026-59456 | Spring LDAP | December 17, 2026 | 9 versions
| MEDIUM | </security/cve-2026-59458> CVE-2026-59458 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59459> CVE-2026-59459 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59460> CVE-2026-59460 | Spring Authorization Server | December 17, 2026 | 2 versions
```

#### Next.js 보안 권고 (`nextjs-ghsa`) — 대상: Next.js
- 원문: https://github.com/vercel/next.js/security/advisories
- 추가 8줄 / 삭제 8줄 · diff: `runs/2026-12-19/diffs/nextjs-ghsa.diff` · 전체 텍스트: `state/latest/nextjs-ghsa.txt`
- 오늘 처음 본 식별자: CVE-2026-154807, CVE-2026-154808, CVE-2026-154809, CVE-2026-154810

```text
"cve_id": "CVE-2026-154807",
"updated_at": "2026-12-17T20:44:48Z",
"cve_id": "CVE-2026-154809",
"updated_at": "2026-12-17T20:46:54Z",
"cve_id": "CVE-2026-154810",
"updated_at": "2026-12-17T20:47:37Z",
"cve_id": "CVE-2026-154808",
"updated_at": "2026-12-17T20:46:09Z",
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-19/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-18.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 351줄 / 삭제 1074줄 · diff: `runs/2026-12-19/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: GHSA-2fwf-9c8x-wc25, GHSA-gcf4-4grr-pjg8, GHSA-pjcp-54pf-p75p, RUSTSEC-2026-0691, RUSTSEC-2026-0692, RUSTSEC-2026-0693

```text
<updated>2026-12-18T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0693: Vulnerability in wasmtime</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0693.html</id>
<updated>2026-12-18T12:00:00+00:00</updated>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0693.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0693: Vulnerability in wasmtime"/>
<published>2026-12-18T12:00:00+00:00</published>
<summary xml:lang="en">GC on another thread misses Wasm stack roots and corrupts GC heap leading to host panic</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/wasmtime/RUSTSEC-2026-0693.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/wasmtime/RUSTSEC-2026-0693.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0693">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0693
</h1>
<span class="subtitle">
<p>GC on another thread misses Wasm stack roots and corrupts GC heap leading to host panic</p>
</span>
</header>
<dl>
<dt id="reported">Reported</dt>
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- CVE-2026-123882: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-123883: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-123884: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-123887: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-123888: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-123889: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-123896: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-123897: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-123901: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-154807: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-154808: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-154809: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-154810: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59402: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59420: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59421: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59422: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59423: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59424: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59447: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59448: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59449: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59451: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59453: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59455: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59456: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59458: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59459: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-59460: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.17 · 전체 1853건 · 최근 7일 신규 27건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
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

대상 구간(UTC) 2026-12-17T20:24:03.567Z ~ 2026-12-18T20:22:41.903Z · 새 CVE 597건 · 감시 제품 해당 0건 · 기준 통과 0건 · EPSS 조회 skipped
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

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

**새로 생김 (기준 2026-12-18 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 3개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- semver 6.3.1 → 6.3.2 · 최고 CVSS 6.2 · 권고 1건 · CVE-2026-137201
- semver 7.7.3 → 7.8.6 · 최고 CVSS 6.2 · 권고 1건 · CVE-2026-137201
- minimatch 11.0.9 → 11.0.10 · 최고 CVSS 3.7 · 권고 1건 · CVE-2026-141514

