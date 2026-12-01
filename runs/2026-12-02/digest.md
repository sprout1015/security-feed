# 보안 수집 요약 — 2026-12-02

수집 시각: 2026-12-02T05:48+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 3개 · 새 KEV 2건 (CVE-2026-125160, CVE-2026-61500) · 레이더 대상 CVE 0건 · 라이브러리 새 항목 1건 · 해결 0건
- 조용한 날: 아니오

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 3 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 6줄 / 삭제 6줄 · diff: `runs/2026-12-02/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| MEDIUM | </security/cve-2026-59273> CVE-2026-59273 | Spring Security | November 19, 2026 | 8 versions
| LOW | </security/cve-2026-59337> CVE-2026-59337 | Spring AI | November 19, 2026 | 4 versions
| MEDIUM | </security/cve-2026-59348> CVE-2026-59348 | Spring AI | November 19, 2026 | 2 versions
| MEDIUM | </security/cve-2026-59350> CVE-2026-59350 | Spring Web Services | November 19, 2026 | 5 versions
| MEDIUM | </security/cve-2026-59362> CVE-2026-59362 | Spring Integration | November 19, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59364> CVE-2026-59364 | Spring Integration | November 19, 2026 | 7 versions
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 482줄 / 삭제 441줄 · diff: `runs/2026-12-02/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: CVE-2026-61725, GHSA-hxgq-9wwm-g797, GHSA-qh76-45cr-8xrc, RUSTSEC-2026-0624, RUSTSEC-2026-0625, RUSTSEC-2026-0626

```text
<updated>2026-12-01T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0625: Vulnerability in libcrux-ecdsa</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0625.html</id>
<updated>2026-12-01T12:00:00+00:00</updated>
<category term="crypto-failure"/>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0625.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0625: Vulnerability in libcrux-ecdsa"/>
<published>2026-12-01T12:00:00+00:00</published>
<summary xml:lang="en">Timing side channel in P-256 scalar validation leaks leading zero bytes of nonces and signing keys</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/libcrux-ecdsa/RUSTSEC-2026-0625.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/libcrux-ecdsa/RUSTSEC-2026-0625.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0625">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0625
</h1>
<span class="subtitle">
<p>Timing side channel in P-256 scalar validation leaks leading zero bytes of nonces and signing keys</p>
</span>
</header>
<dl>
```

#### OpenSSL Vulnerabilities (`openssl-vulns`) — 대상: OpenSSL
- 원문: https://openssl-library.org/news/vulnerabilities/
- 추가 210줄 / 삭제 0줄 · diff: `runs/2026-12-02/diffs/openssl-vulns.diff` · 전체 텍스트: `state/latest/openssl-vulns.txt`
- 오늘 처음 본 식별자: CVE-2026-120665, CVE-2026-120666, CVE-2026-120667, CVE-2026-123780

```text
<#CVE-2026-120665>
CVE-2026-120665
Severity
Moderate
Published at
1 December 2026
Title
ECH Server Name Verification Bypass after HelloRetryRequest
Found by
Anthropic's OSS Scanner, Laurent Gaffie (secorizon.com), Igor Morgenstern (Aisle Research), Khaled Suliman (Aisle Research) and Sabith Saheb
Fix developed by
Sabith Saheb
Affected
from 4.1.0 before 4.1.1
from 4.0.0 before 4.0.4
References
<https://www.cve.org/CVERecord?id=CVE-2026-120665> CVE Record
OpenSSL Advisory
4.1.1 git commit
4.0.4 git commit
Issue summary: A TLS client using Encrypted Client Hello (ECH) can be made to
accept a certificate for a domain chosen by an attacker as valid for the
server name the application requested.
Impact summary: An attacker who can forge DNS responses to a client can
impersonate any server the client connects to using ECH. The client then sends
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-120665** 점수 없음  · ECH Server Name Verification Bypass after HelloRetryRequest · 영향: OpenSSL/OpenSSL: 4.1.0 ~ <4.1.1, 4.0.0 ~ <4.0.4
- **CVE-2026-120666** 점수 없음  · AES-SIV Silently Ignores Additional Authenticated Data Supplied After Plaintext · 영향: OpenSSL/OpenSSL: 4.1.0 ~ <4.1.1, 4.0.0 ~ <4.0.4, 3.5.0 ~ <3.5.10, 3.0.0 ~ <3.0.24
- **CVE-2026-120667** HIGH 7.5 · Heap Buffer Overflow When Re-Encoding Cached ASN.1 Items Above INT_MAX · 영향: OpenSSL/OpenSSL: 4.1.0 ~ <4.1.1, 4.0.0 ~ <4.0.4
- **CVE-2026-123780** HIGH 7.5 · Unbounded Memory Growth in ECH Transcript Buffer From Repeated ClientHellos · 영향: OpenSSL/OpenSSL: 4.1.0 ~ <4.1.1, 4.0.0 ~ <4.0.4
- **CVE-2026-61725** MEDIUM 6.1 · sevenz-rust2: unchecked 7z entry paths permit traversal and absolute-path file overwrites · 영향: hasenbanck/sevenz-rust2: < 0.21.1

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, .NET Announcements, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.11.30 · 전체 1810건 · 최근 7일 신규 15건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-11-30 | CVE-2026-125160 | TYPO3 / TYPO3 CMS | - | Unknown | 2026-12-14 |
| 2026-11-30 | CVE-2026-61500 | Rejetto / HTTP File Server (HFS) | - | Unknown | 2026-12-03 |
| 2026-11-27 | CVE-2026-120705 | OSGeo / GeoServer | - | Unknown | 2026-11-30 |
| 2026-11-27 | CVE-2026-129243 | OSGeo / GeoServer | - | Unknown | 2026-11-30 |
| 2026-11-27 | CVE-2026-136716 | Drupal / Core | - | Unknown | 2026-11-30 |
| 2026-11-25 | CVE-2026-103406 | Hewlett Packard Enterprise (HPE) / Juniper Session Smart Conductor and Session Smart Router | - | Unknown | 2026-11-28 |
| 2026-11-25 | CVE-2026-133469 | Vates / Xen Orchestra | - | Unknown | 2026-11-28 |
| 2026-11-25 | CVE-2025-41450 | Danfoss / AK-SM 800A Series | - | Unknown | 2026-12-09 |
| 2026-11-25 | CVE-2023-25914 | Danfoss / AK-SM 800A Series | - | Unknown | 2026-11-28 |
| 2026-11-25 | CVE-2023-25915 | Danfoss / AK-SM 800A Series | - | Unknown | 2026-11-28 |
| 2026-11-25 | CVE-2026-133324 | Mitel / MiCollab | - | Unknown | 2026-11-28 |
| 2026-11-25 | CVE-2026-133275 | Mitel / MiCollab | - | Unknown | 2026-11-28 |
| 2026-11-25 | CVE-2026-133311 | Mitel / MiCollab | - | Unknown | 2026-12-09 |
| 2026-11-25 | CVE-2026-133303 | Mitel / MiCollab | - | Unknown | 2026-11-28 |
| 2026-11-25 | CVE-2026-133323 | Mitel / MiCollab | - | Unknown | 2026-11-28 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-11-30T20:46:37.547Z ~ 2026-12-01T20:36:59.337Z · 새 CVE 635건 · 감시 제품 해당 5건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: OpenSSL 4, PHP 1

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 832개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 5f73a69 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 1건

### 서비스: alpha-match (1건 · 패키지 1014개 · lock 4개)
전체: 패키지 1개에 권고 1건 · CVSS 7.0 이상 패키지 1개

**새로 생김 (기준 2026-12-01 대비, 1개)** — 루틴은 이것만 새로 판단한다
- cross-spawn 7.0.6 → 7.1.0 · 최고 CVSS 9.2 · 권고 1건 · CVE-2026-137199

**해결됨 (0개)**
- 없음

