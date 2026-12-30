# 보안 수집 요약 — 2026-12-31

수집 시각: 2026-12-31T05:50+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 2개 · 새 KEV 0건 · 레이더 대상 CVE 0건 · 라이브러리 새 항목 1건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Opus — 라이브러리 새 항목·새 권고 1건

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 2 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-31/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-30.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 355줄 / 삭제 1274줄 · diff: `runs/2026-12-31/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: GHSA-v9rf-3vmw-55xv, RUSTSEC-2026-0740, RUSTSEC-2026-0741, RUSTSEC-2026-0742

```text
<updated>2026-12-30T12:00:00Z</updated>
<entry>
<title>RUSTSEC-2026-0742: http-types is unmaintained</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0742.html</id>
<updated>2026-12-30T12:00:00Z</updated>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0742.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0742: http-types is unmaintained" />
<published>2026-12-30T12:00:00Z</published>
<summary xml:lang="en">`http-types` is unmaintained</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/http-types/RUSTSEC-2026-0742.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/http-types/RUSTSEC-2026-0742.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0742">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0742
</h1>
<span class="subtitle">
<p>
<code>http-types</code> is unmaintained</p>
</span>
</header>
<dl>
```

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Spring Security Advisories, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.29 · 전체 1874건 · 최근 7일 신규 7건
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

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-29T20:44:21.650Z ~ 2026-12-30T20:44:16.991Z · 새 CVE 577건 · 감시 제품 해당 2건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: Linux kernel 1, nginx 1

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 844개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 97b9d51 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 2건

### 서비스: alpha-match (2건 · 패키지 1025개 · lock 4개)
전체: 패키지 2개에 권고 2건 · CVSS 7.0 이상 패키지 1개

**새로 생김 (기준 2026-12-30 대비, 1개)** — 루틴은 이것만 새로 판단한다
- minimatch 11.0.18 → 11.0.25 · 최고 CVSS 5.9 · 권고 1건 · CVE-2026-162207

**해결됨 (0개)**
- 없음

**기존 미조치 1개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- es-toolkit 1.43.0 → 1.53.1 · 최고 CVSS 8.1 · 권고 1건 · CVE-2026-144776

