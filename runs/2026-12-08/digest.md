# 보안 수집 요약 — 2026-12-08

수집 시각: 2026-12-08T05:48+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 4개 · 새 KEV 0건 · 레이더 대상 CVE 3건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Opus — 레이더 기준 통과 CVE: CVE-2026-143754, CVE-2026-143522, CVE-2026-143551
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 4 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 8줄 / 삭제 8줄 · diff: `runs/2026-12-08/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| HIGH | </security/cve-2026-123886> CVE-2026-123886 | Spring Data Elasticsearch | November 19, 2026 | 2 versions
| MEDIUM | </security/cve-2026-59273> CVE-2026-59273 | Spring Security | November 19, 2026 | 8 versions
| LOW | </security/cve-2026-41698> CVE-2026-41698 | Spring Vault | November 19, 2026 | 7 versions
| LOW | </security/cve-2026-59336> CVE-2026-59336 | Spring AI | November 19, 2026 | 4 versions
| HIGH | </security/cve-2026-59333> CVE-2026-59333 | Spring Security | November 19, 2026 | 2 versions
| MEDIUM | </security/cve-2026-59342> CVE-2026-59342 | Spring Data MongoDB | November 19, 2026 | 7 versions
| HIGH | </security/cve-2026-59361> CVE-2026-59361 | Spring AI | November 19, 2026 | 4 versions
| MEDIUM | </security/cve-2026-59364> CVE-2026-59364 | Spring Integration | November 19, 2026 | 7 versions
```

#### Laravel 보안 권고 (GitHub) (`laravel-ghsa`) — 대상: Laravel
- 원문: https://github.com/laravel/framework/security/advisories
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-08/diffs/laravel-ghsa.diff` · 전체 텍스트: `state/latest/laravel-ghsa.txt`

```text
"vulnerable_version_range": ">13.19.0, <13.45.0"
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 25줄 / 삭제 25줄 · diff: `runs/2026-12-08/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
Microsoft Security Advisory CVE-2026-114149 - ASP.NET Core Denial of Service Vulnerability
.NET 8.0.NET 9.0.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#511 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-114150 - ASP.NET Core Information Disclosure Vulnerability
.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#514 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-114156 - ASP.NET Core Security Feature Bypass Vulnerability
dotnet/announcements#510 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-114147 - ASP.NET Core Denial of Service Vulnerability
.NET 8.0.NET 9.0.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#509 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-114157 - ASP.NET Core Security Feature Bypass Vulnerability
.NET 8.0.NET 9.0.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#507 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-109476 - ASP.NET Core Information Disclosure Vulnerability
.NET 8.0.NET 9.0.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#508 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-118749 - ASP.NET Core Denial of Service Vulnerability
dotnet/announcements#505 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-109481 - ASP.NET Core Elevation of Privilege Vulnerability
.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#506 · by Filter by author bribrothers was closed on Nov 10, 2026 · Duplicate
Microsoft Security Advisory CVE-2026-114155 - .NET Elevation of Privilege Vulnerability
.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#502 · Filter by author bribrothers opened on Nov 10, 2026
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 1463줄 / 삭제 2812줄 · diff: `runs/2026-12-08/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: GHSA-679r-jwc5-r5m3, GHSA-pm3v-fg6w-qmc6, GHSA-r2hw-7cvg-2mf3, GHSA-x486-6jjc-phfp, GHSA-xgr3-5r42-qpg4, GHSA-xx2g-fvcw-25r5, RUSTSEC-2026-0649, RUSTSEC-2026-0650, RUSTSEC-2026-0651, RUSTSEC-2026-0652, RUSTSEC-2026-0653, RUSTSEC-2026-0654, RUSTSEC-2026-0655, RUSTSEC-2026-0656, RUSTSEC-2026-0657, RUSTSEC-2026-0658

```text
<updated>2026-12-07T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0649: Vulnerability in serde_json</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0649.html</id>
<updated>2026-12-07T12:00:00+00:00</updated>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0649.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0649: Vulnerability in serde_json"/>
<published>2026-12-07T12:00:00+00:00</published>
<summary xml:lang="en">Deserializing RawValue from Map skips JSON validation</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/serde_json/RUSTSEC-2026-0649.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/serde_json/RUSTSEC-2026-0649.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0649">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0649
</h1>
<span class="subtitle">
<p>Deserializing RawValue from Map skips JSON validation</p>
</span>
</header>
<dl>
<dt id="reported">Reported</dt>
```

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), PHP 연도별 공지 (`php-archive`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.04 · 전체 1814건 · 최근 7일 신규 4건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-04 | CVE-2026-139934 | Microsoft / Azure API Management (APIM) | - | Unknown | 2026-12-07 |
| 2026-12-04 | CVE-2026-80325 | Ping Identity / PingIDM | - | Unknown | 2026-12-07 |
| 2026-12-04 | CVE-2026-80326 | Ping Identity / PingIDM | - | Unknown | 2026-12-07 |
| 2026-12-03 | CVE-2026-87887 | Acronis / Acronis Backup | - | Unknown | 2026-12-17 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-06T18:36:27.630Z ~ 2026-12-07T20:38:46.486Z · 새 CVE 793건 · 감시 제품 해당 350건 · 기준 통과 3건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

### 기반 구성요소

- **CVE-2026-143754** [Linux kernel] CVSS 9.8 · net: bcm4908_enet: order the TX ring index accesses
  - 영향 범위(공식 레코드): Linux/Linux: 12bb508bfe5a564c36864b12253db23cac83bfa1 ~ <a99f2a510387c5b761330eba33bab0d415d02d0b, 12bb508bfe5a564c36864b12253db23cac83bfa1 ~ <be7676f0afe95da317af229f83ad3de5ba6d679f, 12bb508bfe5a564c36864b12253db23cac83bfa1 ~ <8d3e24a0dda4e3469eed7db4c31deae0276eedba, 12bb508bfe5a564c36864b12253db23cac83bfa1 ~ <0cc52e5ddb0ef728526fb474946cca65e37611f9, 12bb508bfe5a564c36864b12253db23cac83bfa1 ~ <c13f71581a0b6125a53598a2b103d3ba22938487, 12bb508bfe5a564c36864b12253db23cac83bfa1 ~ <ebe31472ad0a08e19a31a6647b99c6b51f90026c; Linux/Linux: 5.13 · https://www.cve.org/CVERecord?id=CVE-2026-143754
- **CVE-2026-143522** [Linux kernel] CVSS 9.8 · net: prevent receive header offset overflow during decapsulation
  - 영향 범위(공식 레코드): Linux/Linux: 1a37e412a0225fcba5587f24c0dfc7636efc8b69 ~ <de0c4883934faafed8f6e3bcf70dcc3b25d0b736, 1a37e412a0225fcba5587f24c0dfc7636efc8b69 ~ <24c33bbd11c6f0a6d10a445d91d8e38051224610, 1a37e412a0225fcba5587f24c0dfc7636efc8b69 ~ <b9a3f7f7e5968c790fa6f18879d1bdedc0f74592, 1a37e412a0225fcba5587f24c0dfc7636efc8b69 ~ <ba32c1eb980074198d4eb217611729b4cda47745, 1a37e412a0225fcba5587f24c0dfc7636efc8b69 ~ <28393c7f1c07d4877312572234b2b9f7a82c7fe7, 1a37e412a0225fcba5587f24c0dfc7636efc8b69 ~ <b10c986f1769287270de248548476f6dc2275d59; Linux/Linux: 3.11 · https://www.cve.org/CVERecord?id=CVE-2026-143522
- **CVE-2026-143551** [Linux kernel] CVSS 9.4 · RDMA/srpt: widen the indirect RDMA context counters
  - 영향 범위(공식 레코드): Linux/Linux: b99f8e4d7bcd3bfbb3cd965918523299370d0cb2 ~ <543dcbf914a681abd984f5bf8aea9f087f8bcc4e, b99f8e4d7bcd3bfbb3cd965918523299370d0cb2 ~ <61b96700ecbbcd44cd7036c759df7cd12e684d86, b99f8e4d7bcd3bfbb3cd965918523299370d0cb2 ~ <71dd4f0bc1732c9b58379b9b5827e10bc7c6859a, b99f8e4d7bcd3bfbb3cd965918523299370d0cb2 ~ <cec10eab37a9a76c125a18821f4deae0d12c22c5, b99f8e4d7bcd3bfbb3cd965918523299370d0cb2 ~ <eafafeb2f9cf99f044729ea5747771fd614a1ef8, b99f8e4d7bcd3bfbb3cd965918523299370d0cb2 ~ <013eb66a8ef25ef531bf41d79815948ab4938571; Linux/Linux: 4.7 · https://www.cve.org/CVERecord?id=CVE-2026-143551

기준 미달(보고 안 함) 제품별 건수: Linux kernel 347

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

**새로 생김 (기준 2026-12-07 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 1개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- minimatch 11.0.9 → 11.0.10 · 최고 CVSS 3.7 · 권고 1건 · CVE-2026-141514

