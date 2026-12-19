# 보안 수집 요약 — 2026-12-20

수집 시각: 2026-12-20T04:47+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 4개 · 새 KEV 10건 (CVE-2026-152070, CVE-2026-152079, CVE-2026-146888, CVE-2026-146879, CVE-2026-146868) · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 3건
- 조용한 날: 아니오
- 담당 모델: Sonnet (Opus가 필요한 새 항목 없음)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 4 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 3줄 / 삭제 3줄 · diff: `runs/2026-12-20/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| LOW | </security/cve-2026-123887> CVE-2026-123887 | Micrometer | December 17, 2026 | 7 versions
| MEDIUM | </security/cve-2026-59420> CVE-2026-59420 | Spring Authorization Server | December 17, 2026 | 2 versions
| LOW | </security/cve-2026-59449> CVE-2026-59449 | Spring Authorization Server | December 17, 2026 | 2 versions
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-20/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-19.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 907줄 / 삭제 911줄 · diff: `runs/2026-12-20/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: RUSTSEC-2026-0694

```text
<updated>2026-12-19T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0694: Vulnerability in ws_stream_tungstenite</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0694.html</id>
<updated>2026-12-19T12:00:00+00:00</updated>
<category term="denial-of-service"/>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0694.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0694: Vulnerability in ws_stream_tungstenite"/>
<published>2026-12-19T12:00:00+00:00</published>
<summary xml:lang="en">Stack overflow when the remote sends many messages without data</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/ws_stream_tungstenite/RUSTSEC-2026-0694.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/ws_stream_tungstenite/RUSTSEC-2026-0694.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0694">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0694
</h1>
<span class="subtitle">
<p>Stack overflow when the remote sends many messages without data</p>
</span>
</header>
<dl>
```

#### Kubernetes Official CVE Feed (`k8s-cve-feed`) — 대상: Kubernetes
- 원문: https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json
- 추가 53줄 / 삭제 1줄 · diff: `runs/2026-12-20/diffs/k8s-cve-feed.diff` · 전체 텍스트: `state/latest/k8s-cve-feed.txt`
- 오늘 처음 본 식별자: CVE-2026-150035, CVE-2026-153059, CVE-2026-153060, CVE-2026-153061, GHSA-cw6g-gw8v-5hq7, GHSA-hxf7-fh84-qwmh, GHSA-j8rp-m8w3-6jwm, GHSA-qwpp-jxj9-mmg2

```text
"updated_at": "2026-12-19T13:09:33Z"
"google_group_url": "https://groups.google.com/g/kubernetes-announce/search?q=CVE-2026-153061",
"issue_number": 145137
},
"content_text": "Two flaws were discovered in Cluster API Provider Azure (CAPZ) versions 1.19.0 and later affecting `AzureClusterIdentity` objects of type `UserAssignedIdentityCredential`: (1) `spec.userAssignedIdentityCredentialsPath` was not restricted to operator-allowed directories, allowing a tenant to point at another identity's credentials file mounted on the CAPZ controller manager, and (2) the credential cache keyed `UserAssignedIdentityCredential` entries only by Azure authority host and credential type (ignoring the path), causing subsequent identities on the same cloud to reuse the first cached credential. While file contents are not copied to the tenant, a tenant who can create or update an `AzureClusterIdentity` on a management cluster with multiple mounted managed identities can cause CAPZ to act in Azure as another managed identity.\n\nThis issue has been rated **High** ([CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:C/C:H/I:H/A:H), 8.5) and assigned **CVE-2026-153061**.\n\n### Am I vulnerable?\n\nCore Kubernetes clusters and control-plane components are not affected. Only management clusters running Cluster API Provider Azure (`kubernetes-sigs/cluster-api-provider-azure`) are affected. See the GitHub Security Advisory below for detailed exposure criteria and mitigations.\n\n#### Affected Versions\n\n- `cluster-api-provider-azure` **1.19.0** - **1.26.2**\n- `cluster-api-provider-azure` **1.27.0** - **1.27.1**\n- `cluster-api-provider-azure` **1.28.0** - **1.28.1**\n\n#### Fixed Versions\n\n- `cluster-api-provider-azure` **1.26.3**\n- `cluster-api-provider-azure` **1.27.2**\n- `cluster-api-provider-azure` **1.28.2**\n- `cluster-api-provider-azure` **1.29.0**\n\n#### Additional Details\n\n- GitHub Security Advisory: https://github.com/kubernetes-sigs/cluster-api-provider-azure/security/advisories/GHSA-cw6g-gw8v-5hq7\n- Fix: https://github.com/kubernetes-sigs/cluster-api-provider-azure/commit/95120ca8fba907fd0bed79d2d23da1d095370a9d\n- Releases:\n - https://github.com/kubernetes-sigs/cluster-api-provider-azure/releases/tag/v1.26.3\n - https://github.com/kubernetes-sigs/cluster-api-provider-azure/releases/tag/v1.27.2\n - https://github.com/kubernetes-sigs/cluster-api-provider-azure/releases/tag/v1.28.2\n - https://github.com/kubernetes-sigs/cluster-api-provider-azure/releases/tag/v1.29.0\n\n#### Acknowledgements\n\nThis vulnerability was reported by wakefield (HackerOne). The fix was developed and coordinated by Jack Francis and the Cluster API Provider Azure maintainers.\n\n<!-- labels -->\n/area security\n/kind bug\n/committee security-response\n/label official-cve-feed\n/sig cluster-lifecycle\n",
"date_published": "2026-12-19T00:01:10Z",
"external_url": "https://www.cve.org/cverecord?id=CVE-2026-153061",
"id": "CVE-2026-153061",
"status": "fixed",
"summary": "cluster-api-provider-azure: AzureClusterIdentity userAssignedIdentityCredentialsPath allows authenticating as another managed identity",
"url": "https://github.com/kubernetes/kubernetes/issues/145137"
},
{
"_kubernetes_io": {
"google_group_url": "https://groups.google.com/g/kubernetes-announce/search?q=CVE-2026-153060",
"issue_number": 145136
},
"content_text": "A security issue was discovered in Cluster API Provider Azure (CAPZ) where the namespace field of `AzureClusterIdentity.spec.clientSecret` was not validated against the identity's own namespace. On management clusters where non-cluster-admin users can create or update `AzureClusterIdentity` objects, a tenant can reference a service principal credentials Secret in another namespace they cannot read. Because the CAPZ controller has cluster-wide Secret access, it uses those credentials to authenticate to Azure and copies them into `<cluster>-aso-secret` and `azure.json` Secrets in the tenant's namespace.\n\nThis issue has been rated **Critical** ([CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H), 9.9) and assigned **CVE-2026-153060**.\n\n### Am I vulnerable?\n\nCore Kubernetes clusters and control-plane components are not affected. Only management clusters running Cluster API Provider Azure (`kubernetes-sigs/cluster-api-provider-azure`) are affected. See the GitHub Security Advisory below for detailed exposure criteria and mitigations.\n\n#### Affected Versions\n\n- `cluster-api-provider-azure` < **1.26.3**\n- `cluster-api-provider-azure` **1.27.0** - **1.27.1**\n- `cluster-api-provider-azure` **1.28.0** - **1.28.1**\n\n#### Fixed Versions\n\n- `cluster-api-provider-azure` **1.26.3**\n- `cluster-api-provider-azure` **1.27.2**\n- `cluster-api-provider-azure` **1.28.2**\n- `cluster-api-provider-azure` **1.29.0**\n\n#### Additional Details\n\n- GitHub Security Advisory: https://github.com/kubernetes-sigs/cluster-api-provider-azure/security/advisories/GHSA-hxf7-fh84-qwmh\n- Fix: https://github.com/kubernetes-sigs/cluster-api-provider-azure/commit/cf86a662946f68b82b25f0997d72f1cb376b975a\n- Releases:\n - https://github.com/kubernetes-sigs/cluster-api-provider-azure/releases/tag/v1.26.3\n - https://github.com/kubernetes-sigs/cluster-api-provider-azure/releases/tag/v1.27.2\n - https://github.com/kubernetes-sigs/cluster-api-provider-azure/releases/tag/v1.28.2\n - https://github.com/kubernetes-sigs/cluster-api-provider-azure/releases/tag/v1.29.0\n\n#### Acknowledgements\n\nThis vulnerability was reported by 0xVijay. The fix was developed and coordinated by Jack Francis and the Cluster API Provider Azure maintainers.\n\n<!-- labels -->\n/area security\n/kind bug\n/committee security-response\n/label official-cve-feed\n/sig cluster-lifecycle\n",
"date_published": "2026-12-19T00:01:09Z",
"external_url": "https://www.cve.org/cverecord?id=CVE-2026-153060",
"id": "CVE-2026-153060",
"status": "fixed",
"summary": "cluster-api-provider-azure: AzureClusterIdentity spec.clientSecret allows reading and using Azure credentials from another namespace",
"url": "https://github.com/kubernetes/kubernetes/issues/145136"
},
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-150035** CRITICAL 9.9 · cluster-api-provider-azure: AzureClusterIdentity allowedNamespaces not enforced outside AzureCluster and AzureManagedControlPlane controllers · 영향: Kubernetes/cluster-api-provider-azure: <1.26.3, 1.27.0 ~ <1.27.2, 1.28.0 ~ <1.28.2
- **CVE-2026-153059** CRITICAL 9.6 · cluster-api-provider-azure: AzureClusterIdentity spec.certPath allows reading arbitrary files from the CAPZ controller pod · 영향: Kubernetes/cluster-api-provider-azure: 1.18.0 ~ <1.26.3, 1.27.0 ~ <1.27.2, 1.28.0 ~ <1.28.2
- **CVE-2026-153060** CRITICAL 9.9 · cluster-api-provider-azure: AzureClusterIdentity spec.clientSecret allows reading and using Azure credentials from another namespace · 영향: Kubernetes/cluster-api-provider-azure: <1.26.3, 1.27.0 ~ <1.27.2, 1.28.0 ~ <1.28.2
- **CVE-2026-153061** HIGH 8.5 · cluster-api-provider-azure: AzureClusterIdentity userAssignedIdentityCredentialsPath allows authenticating as another managed identity · 영향: Kubernetes/cluster-api-provider-azure: 1.19.0 ~ <1.26.3, 1.27.0 ~ <1.27.2, 1.28.0 ~ <1.28.2

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Django Security Archive, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, Go Vulnerability Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.18 · 전체 1861건 · 최근 7일 신규 37건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-18 | CVE-2026-152070 | Acronis / Acronis Backup | - | Unknown | 2027-01-01 |
| 2026-12-18 | CVE-2026-152079 | Acronis / Acronis Backup | - | Unknown | 2027-01-01 |
| 2026-12-18 | CVE-2026-146888 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-146879 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-146868 | Mitel / MiCollab and MiVoice | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-146859 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-146857 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-155117 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-155111 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
| 2026-12-18 | CVE-2026-155112 | Mitel / MiCollab | - | Unknown | 2026-12-21 |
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

대상 구간(UTC) 2026-12-18T20:22:41.903Z ~ 2026-12-19T18:35:58.752Z · 새 CVE 432건 · 감시 제품 해당 19건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: curl 18, sudo 1

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 844개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 97b9d51 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 0건

### 서비스: alpha-match (0건 · 패키지 1025개 · lock 4개)
전체: 패키지 0개에 권고 0건 · CVSS 7.0 이상 패키지 0개

**새로 생김 (기준 2026-12-19 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (3개)**
- semver 6.3.1
- semver 7.7.3
- minimatch 11.0.9

