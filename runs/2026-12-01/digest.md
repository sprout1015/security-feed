# 보안 수집 요약 — 2026-12-01

수집 시각: 2026-12-01T05:49+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 2개 · 새 KEV 0건 · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 2 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 2줄 / 삭제 2줄 · diff: `runs/2026-12-01/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| MEDIUM | </security/cve-2026-59353> CVE-2026-59353 | Spring Web Services | November 19, 2026 | 5 versions
| MEDIUM | </security/cve-2026-59363> CVE-2026-59363 | Spring Integration | November 19, 2026 | 7 versions
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 246줄 / 삭제 665줄 · diff: `runs/2026-12-01/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: GHSA-7p29-gw5p-v3h6, RUSTSEC-2026-0622, RUSTSEC-2026-0623

```text
<updated>2026-11-30T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0623: wavers is unmaintained</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0623.html</id>
<updated>2026-11-30T12:00:00+00:00</updated>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0623.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0623: wavers is unmaintained"/>
<published>2026-11-30T12:00:00+00:00</published>
<summary xml:lang="en">`wavers` is unmaintained</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/wavers/RUSTSEC-2026-0623.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/wavers/RUSTSEC-2026-0623.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0623">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0623
</h1>
<span class="subtitle">
<p>
<code>wavers</code> is unmaintained</p>
</span>
</header>
<dl>
```

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), PHP ChangeLog 8 (`php-changelog-8`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, .NET Announcements, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.11.27 · 전체 1808건 · 최근 7일 신규 16건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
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
| 2026-11-24 | CVE-2026-132224 | Optimizely / Web Experimentation | - | Unknown | 2026-11-27 |
| 2026-11-24 | CVE-2026-131914 | Idunno / AntiCsrf | - | Unknown | 2026-11-27 |
| 2026-11-24 | CVE-2026-132165 | Drupal / Core | - | Unknown | 2026-11-27 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-11-29T20:31:29.233Z ~ 2026-11-30T20:46:37.547Z · 새 CVE 1778건 · 감시 제품 해당 1262건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: Linux kernel 1261, Spring 1

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 832개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 5f73a69 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 0건

### 서비스: alpha-match (0건 · 패키지 1014개 · lock 4개)
전체: 패키지 0개에 권고 0건 · CVSS 7.0 이상 패키지 0개

**새로 생김 (기준 2026-11-30 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

