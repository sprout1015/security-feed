# 보안 수집 요약 — 2027-01-02

수집 시각: 2027-01-02T05:49+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 4개 · 새 KEV 0건 · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Sonnet (Opus가 필요한 새 항목 없음)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 31 · 바뀜 4 · 실패 1

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### PHP ChangeLog 8 (`php-changelog-8`) — 대상: PHP 8.x
- 원문: https://www.php.net/ChangeLog-8.php
- 추가 0줄 / 삭제 1줄 · diff: `runs/2027-01-02/diffs/php-changelog-8.diff` · 전체 텍스트: `state/latest/php-changelog-8.txt`

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 4줄 / 삭제 4줄 · diff: `runs/2027-01-02/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| HIGH | </security/cve-2026-123882> CVE-2026-123882 | Spring Integration | December 17, 2026 | 9 versions
| HIGH | </security/cve-2026-123897> CVE-2026-123897 | Spring Framework | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59402> CVE-2026-59402 | Spring Security | December 17, 2026 | 6 versions
| MEDIUM | </security/cve-2026-59461> CVE-2026-59461 | Spring Cloud Gateway | December 17, 2026 | 7 versions
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2027-01-02/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-12-01.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 1269줄 / 삭제 321줄 · diff: `runs/2027-01-02/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: CVE-2026-163707, GHSA-8x24-vv43-ggqm, GHSA-gf42-7pv2-hvwf, GHSA-jpqc-cvpm-8cx4, GHSA-vc22-xwx5-fq55, GHSA-xwm9-9h77-4frg, RUSTSEC-2026-0751, RUSTSEC-2026-0752, RUSTSEC-2026-0753, RUSTSEC-2026-0754, RUSTSEC-2026-0755, RUSTSEC-2026-0756, RUSTSEC-2026-0757, RUSTSEC-2026-0758, RUSTSEC-2027-0001

```text
<updated>2027-01-01T12:00:00Z</updated>
<entry>
<title>RUSTSEC-2027-0001: Vulnerability in paypal-rs</title>
<id>https://rustsec.org/advisories/RUSTSEC-2027-0001.html</id>
<updated>2027-01-01T12:00:00Z</updated>
<category term="format-injection" />
<link href="https://rustsec.org/advisories/RUSTSEC-2027-0001.html" rel="alternate" type="text/html" title="RUSTSEC-2027-0001: Vulnerability in paypal-rs" />
<published>2027-01-01T12:00:00Z</published>
<summary xml:lang="en">Unescaped ids let untrusted input change the PayPal endpoint of a request</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/paypal-rs/RUSTSEC-2027-0001.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/paypal-rs/RUSTSEC-2027-0001.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2027-0001">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2027-0001
</h1>
<span class="subtitle">
<p>Unescaped ids let untrusted input change the PayPal endpoint of a request</p>
</span>
</header>
<dl>
```

### 수집 실패

- PHP 연도별 공지 (`php-archive`): HTTP 404

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-163707** LOW 3.7 · The ammonia crate 4.2.0 before 4.2.9 for Rust allows a panic via deeply nested C · 영향: ammonia project/ammonia: 4.2.0 ~ <4.2.9

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Django Security Archive, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.31 · 전체 1883건 · 최근 7일 신규 16건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-31 | CVE-2026-160777 | Halo Service Solutions / HaloPSA | - | Unknown | 2027-01-03 |
| 2026-12-30 | CVE-2026-107105 | Trellix / Trellix HX Console | - | Unknown | 2027-01-02 |
| 2026-12-30 | CVE-2026-149566 | Broadcom / VMware vCenter | - | Unknown | 2027-01-02 |
| 2026-12-30 | CVE-2026-13403 | Trellix / Trellix HX Console | - | Unknown | 2027-01-02 |
| 2026-12-30 | CVE-2026-107101 | Trellix / Trellix HX Console | - | Unknown | 2027-01-02 |
| 2026-12-30 | CVE-2026-94182 | PaperCut / PaperCut NG/MF | - | Unknown | 2027-01-02 |
| 2026-12-30 | CVE-2026-160616 | PaperCut / PaperCut NG/MF | - | Unknown | 2027-01-13 |
| 2026-12-30 | CVE-2026-160618 | PaperCut / NG/MF | - | Unknown | 2027-01-13 |
| 2026-12-30 | CVE-2026-160619 | PaperCut / MF | - | Unknown | 2027-01-02 |
| 2026-12-29 | CVE-2026-161211 | Validator / Nu.Validator | - | Unknown | 2027-01-01 |
| 2026-12-29 | CVE-2026-52728 | pluginsGLPI / GenericObject | - | Unknown | 2027-01-01 |
| 2026-12-29 | CVE-2020-15175 | GLPI Project / Teclib / GLPI | - | Unknown | 2027-01-01 |
| 2026-12-29 | CVE-2026-149358 | CAREL / boss Supervisors | - | Unknown | 2027-01-01 |
| 2026-12-28 | CVE-2026-152654 | SonicWall / SMA1000 Appliances | - | Unknown | 2026-12-31 |
| 2026-12-28 | CVE-2026-139968 | Six Apart / Movable Type | - | Unknown | 2026-12-31 |
| 2026-12-28 | CVE-2026-155261 | Rocket Software / Rocket Terminal Emulator | - | Unknown | 2026-12-31 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-31T20:36:34.442Z ~ 2027-01-01T20:48:36.233Z · 새 CVE 335건 · 감시 제품 해당 0건 · 기준 통과 0건 · EPSS 조회 skipped
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 844개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 97b9d51 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 5건

### 서비스: alpha-match (5건 · 패키지 1025개 · lock 4개)
전체: 패키지 4개에 권고 5건 · CVSS 7.0 이상 패키지 2개

**새로 생김 (기준 2027-01-01 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 4개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- es-toolkit 1.43.0 → 1.53.1 · 최고 CVSS 8.1 · 권고 1건 · CVE-2026-144776
- js-yaml 4.3.2 → 4.3.3 · 최고 CVSS 7.5 · 권고 1건 · CVE-2026-162278
- @isaacs/nonrecursive-glob-match 1.1.9 → 1.1.11 · 최고 CVSS 5.9 · 권고 1건 · CVE-2026-162208
- minimatch 11.0.18 → 11.0.25 · 최고 CVSS 5.9 · 권고 2건 · CVE-2026-162207, CVE-2026-162208

