# 보안 수집 요약 — 2026-12-04

수집 시각: 2026-12-04T03:05+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 4개 · 새 KEV 0건 · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Sonnet (Opus가 필요한 새 항목 없음)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 4 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 4줄 / 삭제 4줄 · diff: `runs/2026-12-04/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| LOW | </security/cve-2026-41698> CVE-2026-41698 | Spring Vault | November 19, 2026 | 7 versions
| MEDIUM | </security/cve-2026-59273> CVE-2026-59273 | Spring Security | November 19, 2026 | 8 versions
| HIGH | </security/cve-2026-59331> CVE-2026-59331 | Spring Security | November 19, 2026 | 8 versions
| HIGH | </security/cve-2026-59345> CVE-2026-59345 | Spring AI | November 19, 2026 | 4 versions
```

#### Laravel 보안 권고 (Packagist) (`laravel-packagist`) — 대상: Laravel
- 원문: https://packagist.org/packages/laravel/framework/advisories
- 추가 15줄 / 삭제 1줄 · diff: `runs/2026-12-04/diffs/laravel-packagist.diff` · 전체 텍스트: `state/latest/laravel-packagist.txt`
- 오늘 처음 본 식별자: CVE-2026-142611, CVE-2026-142612, GHSA-8h64-cpq2-9h2g, GHSA-cq3g-fj94-c8p3

```text
(33)
[MEDIUM] <https://github.com/advisories/GHSA-cq3g-fj94-c8p3> Laravel: Empty array key validation bypass
</security-advisories/PKSA-nbbk-znnv-3y2b> PKSA-nbbk-znnv-3y2b
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-142611> CVE-2026-142611
<https://github.com/advisories/GHSA-cq3g-fj94-c8p3> GHSA-cq3g-fj94-c8p3
Affected version: <12.73.0|>=13.0.0,<13.43.0
Reported by:
GitHub
[HIGH] <https://github.com/advisories/GHSA-8h64-cpq2-9h2g> Laravel: Denial of service via crafted JSON request body
</security-advisories/PKSA-273f-gxck-7gpy> PKSA-273f-gxck-7gpy
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-142612> CVE-2026-142612
<https://github.com/advisories/GHSA-8h64-cpq2-9h2g> GHSA-8h64-cpq2-9h2g
Affected version: <12.74.0|>=13.0.0,<13.38.0
Reported by:
GitHub
```

#### Laravel 보안 권고 (GitHub) (`laravel-ghsa`) — 대상: Laravel
- 원문: https://github.com/laravel/framework/security/advisories
- 추가 72줄 / 삭제 63줄 · diff: `runs/2026-12-04/diffs/laravel-ghsa.diff` · 전체 텍스트: `state/latest/laravel-ghsa.txt`
- 오늘 처음 본 식별자: CVE-2026-142610, CVE-2026-142611, CVE-2026-142612, CVE-2026-142622, CVE-2026-142623, CVE-2026-142624, CVE-2026-142625, CVE-2026-142626, CVE-2026-142634, CVE-2026-142635, CVE-2026-142636, CVE-2026-142637, CVE-2026-142638, CVE-2026-142641, CVE-2026-142642, CVE-2026-142643, CVE-2026-142644, CVE-2026-142645, CVE-2026-142647, CVE-2026-142648, CVE-2026-142649, CVE-2026-142650

```text
"cve_id": "CVE-2026-142610",
"updated_at": "2026-12-02T22:11:40Z",
"cve_id": "CVE-2026-142611",
"updated_at": "2026-12-02T22:16:55Z",
"cve_id": "CVE-2026-142612",
"updated_at": "2026-12-02T22:19:43Z",
"cve_id": "CVE-2026-142622",
"updated_at": "2026-12-02T22:22:22Z",
"cve_id": "CVE-2026-142637",
"updated_at": "2026-12-02T22:40:14Z",
"cve_id": "CVE-2026-142644",
"updated_at": "2026-12-02T22:53:10Z",
"cve_id": "CVE-2026-142649",
"updated_at": "2026-12-02T23:04:02Z",
"cve_id": "CVE-2026-142643",
"updated_at": "2026-12-02T22:50:27Z",
"cve_id": "CVE-2026-142624",
"updated_at": "2026-12-02T22:26:25Z",
"cve_id": "CVE-2026-142623",
"updated_at": "2026-12-02T22:24:11Z",
"cve_id": "CVE-2026-142642",
"updated_at": "2026-12-02T22:48:39Z",
"cve_id": "CVE-2026-142641",
"updated_at": "2026-12-02T22:45:59Z",
"cve_id": "CVE-2026-142638",
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 151줄 / 삭제 151줄 · diff: `runs/2026-12-04/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: RUSTSEC-2026-0436, RUSTSEC-2026-0628

```text
<updated>2026-12-03T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0628: Vulnerability in calamine</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0628.html</id>
<updated>2026-12-03T12:00:00+00:00</updated>
<category term="denial-of-service"/>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0628.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0628: Vulnerability in calamine"/>
<published>2026-12-03T12:00:00+00:00</published>
<summary xml:lang="en">calamine: crafted .xls / .xlsb / .ods files cause panics and unbounded allocations (DoS)</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/calamine/RUSTSEC-2026-0628.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/calamine/RUSTSEC-2026-0628.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0628">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0628
</h1>
<span class="subtitle">
<p>calamine: crafted .xls / .xlsb / .ods files cause panics and unbounded allocations (DoS)</p>
</span>
</header>
<dl>
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-142610** HIGH 7.5 · Laravel: Numeric validation can exhaust resources via extreme exponent input · 영향: laravel/framework: < 12.74.0, >= 13.0.0, < 13.44.1
- **CVE-2026-142611** MEDIUM 5.4 · Laravel: Empty array key validation bypass · 영향: laravel/framework: >= 13.0.0, < 13.43.0, < 12.73.0
- **CVE-2026-142612** HIGH 7.5 · Laravel: Denial of service via crafted JSON request body · 영향: laravel/framework: >= 13.0.0, < 13.38.0, < 12.74.0
- **CVE-2026-142622** LOW 3.1 · Laravel: Cross-Origin Auth Token Leakage Through Broadcasting JSONP Callback · 영향: laravel/framework: < 12.53.0
- **CVE-2026-142623** MEDIUM 5.3 · Laravel: Unbounded $ref chain resolution in Illuminate\JsonSchema\Deserializer allows denial of service · 영향: laravel/framework: < 12.73.0, >= 13.0.0, < 13.43.0
- **CVE-2026-142624** MEDIUM 6.5 · Laravel: Nested sometimes validation rules skipped when value is __missing__ · 영향: laravel/framework: >= 13.0.0, < 13.43.0, < 12.72.0
- **CVE-2026-142625** MEDIUM 5.3 · Laravel: Denial of service in email validation via oversized Unicode domains · 영향: laravel/framework: < 12.72.0, >= 13.0.0, < 13.43.0
- **CVE-2026-142626** LOW 3.1 · Laravel: Markdown secured encoding bypassed when Blade views are cached · 영향: laravel/framework: >= 13.0.0, < 13.43.0, < 12.73.0
- **CVE-2026-142634** MEDIUM 5.3 · Laravel: Eloquent mass-assignment guard bypass via attribute-name normalization mismatch · 영향: laravel/framework: >= 13.0.0, < 13.43.0, < 12.73.0
- **CVE-2026-142635** MEDIUM 6.5 · Laravel: IP Spoofing via Host Header in TrustProxies Middleware Forge/Vapor Auto-Detection · 영향: laravel/framework: >= 13.0.0, < 13.43.0, < 12.73.0
- **CVE-2026-142636** MEDIUM 6.8 · Laravel: Sanctum guard can resolve the lowest-ID user when evaluated inside an eager-loaded Eloquent relation definition · 영향: laravel/framework: < 12.73.0
- **CVE-2026-142637** MEDIUM 4.8 · Laravel: Fluent Rule::exists() and Rule::unique() where() values can be interpreted as reserved predicates instead of literal values · 영향: laravel/framework: >= 13.0.0, < 13.43.0, < 12.73.0
- **CVE-2026-142638** MEDIUM 4.2 · Laravel: Unescaped bound attributes on Blade dynamic components that resolve to class-based components · 영향: laravel/framework: >= 13.0.0, < 13.43.0, < 12.73.0
- **CVE-2026-142641** MEDIUM 5.3 · Laravel: File validation bypass via empty input field colliding with an upload in Request::all() · 영향: laravel/framework: >= 13.0.0, < 13.43.0, < 12.73.0
- **CVE-2026-142642** MEDIUM 5.4 · Laravel: XSS via unescaped Stringable values in Blade component attribute bag · 영향: laravel/framework: >= 13.0.0, < 13.43.0, < 12.73.0
- **CVE-2026-142643** MEDIUM 5.3 · Laravel: Validation exists rule can be bypassed with integer or boolean input on MySQL/MariaDB · 영향: laravel/framework: >= 13.0.0, < 13.43.0, < 12.73.0
- **CVE-2026-142644** MEDIUM 5.3 · Laravel: Quadratic regex backtracking in the decimal validation rule can cause denial of service · 영향: laravel/framework: >= 13.0.0, < 13.43.0, < 12.73.0
- **CVE-2026-142645** MEDIUM 4.8 · Laravel: Temporary signed URL expiration bypass · 영향: laravel/framework: < 12.72.0, >= 13.0.0, < 13.41.0
- **CVE-2026-142647** MEDIUM 4.8 · Laravel: Temporary signed URL expiration bypass via unencoded numeric-keyed route parameters · 영향: laravel/framework: < 12.72.0, >= 13.0.0, < 13.41.0
- **CVE-2026-142648** MEDIUM 4.9 · Laravel: Storage Signed URL Mode Confusion · 영향: laravel/framework: >= 13.0.0, < 13.26.0, < 12.67.0
- **CVE-2026-142649** MEDIUM 5.3 · Laravel: `in` / `Rule::in` validation rule bypass via loose comparison · 영향: laravel/framework: < 12.67.0, >= 13.0.0, < 13.26.0
- **CVE-2026-142650** MEDIUM 5.9 · Laravel: SQL Injection in Laravel PostgreSQL Query Grammar · 영향: laravel/framework: >= 13.0.0, < 13.24.0, < 12.67.0

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, .NET Announcements, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.11.30 · 전체 1810건 · 최근 7일 신규 5건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-11-30 | CVE-2026-125160 | TYPO3 / TYPO3 CMS | - | Unknown | 2026-12-14 |
| 2026-11-30 | CVE-2026-61500 | Rejetto / HTTP File Server (HFS) | - | Unknown | 2026-12-03 |
| 2026-11-27 | CVE-2026-120705 | OSGeo / GeoServer | - | Unknown | 2026-11-30 |
| 2026-11-27 | CVE-2026-129243 | OSGeo / GeoServer | - | Unknown | 2026-11-30 |
| 2026-11-27 | CVE-2026-136716 | Drupal / Core | - | Unknown | 2026-11-30 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-02T15:24:17.623Z ~ 2026-12-03T17:57:47.655Z · 새 CVE 1499건 · 감시 제품 해당 647건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: Linux kernel 624, Laravel 22, nginx 1

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 832개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 cbb1501 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 0건

### 서비스: alpha-match (0건 · 패키지 1014개 · lock 4개)
전체: 패키지 0개에 권고 0건 · CVSS 7.0 이상 패키지 0개

**새로 생김 (기준 2026-12-03 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

