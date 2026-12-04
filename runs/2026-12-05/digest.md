# 보안 수집 요약 — 2026-12-05

수집 시각: 2026-12-05T05:49+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 2개 · 새 KEV 1건 (CVE-2026-87887) · 레이더 대상 CVE 1건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Opus — 레이더 기준 통과 CVE: CVE-2026-144579
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 2 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 2줄 / 삭제 2줄 · diff: `runs/2026-12-05/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| HIGH | </security/cve-2026-123886> CVE-2026-123886 | Spring Data Elasticsearch | November 19, 2026 | 2 versions
| LOW | </security/cve-2026-59337> CVE-2026-59337 | Spring AI | November 19, 2026 | 4 versions
```

#### Laravel 보안 권고 (Packagist) (`laravel-packagist`) — 대상: Laravel
- 원문: https://packagist.org/packages/laravel/framework/advisories
- 추가 141줄 / 삭제 1줄 · diff: `runs/2026-12-05/diffs/laravel-packagist.diff` · 전체 텍스트: `state/latest/laravel-packagist.txt`
- 오늘 처음 본 식별자: CVE-2026-142610, CVE-2026-142622, CVE-2026-142623, CVE-2026-142624, CVE-2026-142625, CVE-2026-142626, CVE-2026-142634, CVE-2026-142635, CVE-2026-142636, CVE-2026-142637, CVE-2026-142638, CVE-2026-142641, CVE-2026-142642, CVE-2026-142643, CVE-2026-142644, CVE-2026-142645, CVE-2026-142647, CVE-2026-142648, CVE-2026-142649, CVE-2026-142650, GHSA-559m-v249-7qw2, GHSA-5xc4-gpwg-p8wq, GHSA-6pxv-c29g-cc5h, GHSA-6rv8-qj5v-p8ch, GHSA-9966-43cq-4mpr, GHSA-c25c-x5r7-2v5m, GHSA-cgwv-q695-mj8g, GHSA-ch34-gjmh-c4hp, GHSA-cvfq-f547-rv2g, GHSA-f3ph-5p6j-34xr, GHSA-gvpq-g4gw-8p4x, GHSA-h2hg-mfj4-rg7q, GHSA-h84h-g58v-xg2h, GHSA-hmj2-jgmw-v4m4, GHSA-hv67-wfqj-w9xv, GHSA-hxc4-wvjf-r59p, GHSA-v5ch-g375-82r6, GHSA-vfxr-r8f8-gfmp, GHSA-ww2c-pqp9-rvrq, GHSA-wwq3-m3j5-wv66

```text
(53)
[HIGH] <https://github.com/advisories/GHSA-c25c-x5r7-2v5m> Laravel: Numeric validation can exhaust resources via extreme exponent input
</security-advisories/PKSA-7567-ypy7-f3yn> PKSA-7567-ypy7-f3yn
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-142610> CVE-2026-142610
<https://github.com/advisories/GHSA-c25c-x5r7-2v5m> GHSA-c25c-x5r7-2v5m
Affected version: >=13.0.0,<13.44.1|<12.74.0
Reported by:
GitHub
[LOW] <https://github.com/advisories/GHSA-ww2c-pqp9-rvrq> Laravel: Cross-Origin Auth Token Leakage Through Broadcasting JSONP Callback
</security-advisories/PKSA-sgm8-1xcp-bj7c> PKSA-sgm8-1xcp-bj7c
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-142622> CVE-2026-142622
<https://github.com/advisories/GHSA-ww2c-pqp9-rvrq> GHSA-ww2c-pqp9-rvrq
Affected version: <12.53.0
Reported by:
GitHub
[MEDIUM] <https://github.com/advisories/GHSA-ch34-gjmh-c4hp> Laravel: Fluent Rule::exists() and Rule::unique() where() values can be interpreted as reserved predicates instead of literal values
</security-advisories/PKSA-sr9t-nhyt-2gqs> PKSA-sr9t-nhyt-2gqs
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-142637> CVE-2026-142637
<https://github.com/advisories/GHSA-ch34-gjmh-c4hp> GHSA-ch34-gjmh-c4hp
Affected version: <12.73.0|>=13.0.0,<13.43.0
Reported by:
GitHub
[MEDIUM] <https://github.com/advisories/GHSA-h84h-g58v-xg2h> Laravel: Quadratic regex backtracking in the decimal validation rule can cause denial of service
</security-advisories/PKSA-16fm-tg19-kz9f> PKSA-16fm-tg19-kz9f
<http://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2026-142644> CVE-2026-142644
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-142610** HIGH 7.5 · Laravel: Numeric validation can exhaust resources via extreme exponent input · 영향: laravel/framework: < 12.74.0, >= 13.0.0, < 13.44.1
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

Oracle Security Alerts (`oracle-alerts`), OpenJDK Vulnerability Advisories (`openjdk-advisories`), Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), PHP ChangeLog 8 (`php-changelog-8`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`), Kubernetes Official CVE Feed (`k8s-cve-feed`)

### 변화 없음

Oracle Security Alerts RSS, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, .NET Announcements, RustSec Advisory Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.03 · 전체 1811건 · 최근 7일 신규 3건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-03 | CVE-2026-87887 | Acronis / Acronis Backup | - | Unknown | 2026-12-17 |
| 2026-11-30 | CVE-2026-125160 | TYPO3 / TYPO3 CMS | - | Unknown | 2026-12-14 |
| 2026-11-30 | CVE-2026-61500 | Rejetto / HTTP File Server (HFS) | - | Unknown | 2026-12-03 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-03T17:57:47.655Z ~ 2026-12-04T20:41:12.671Z · 새 CVE 739건 · 감시 제품 해당 2건 · 기준 통과 1건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

### 기반 구성요소

- **CVE-2026-144579** [curl] CVSS 9.2 · curl_cffi 0.15.0 through 0.17.0 SSRF Protection Bypass via Redirect Targets
  - 영향 범위(공식 레코드): lexiforest/curl_cffi: 0.15.0 ~ <=0.17.0 · https://www.cve.org/CVERecord?id=CVE-2026-144579

기준 미달(보고 안 함) 제품별 건수: nginx 1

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

**새로 생김 (기준 2026-12-04 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

