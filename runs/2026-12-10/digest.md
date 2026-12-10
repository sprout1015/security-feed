# 보안 수집 요약 — 2026-12-10

수집 시각: 2026-12-10T11:38+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 10개 · 새 KEV 0건 · 레이더 대상 CVE 4건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Opus — 레이더 기준 통과 CVE: CVE-2026-143948, CVE-2026-143941, CVE-2026-143942, CVE-2026-143943; nodejs-vuln-rss: 식별자 없는 새 줄 3개(새 공지인지 판단 필요)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 10 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`) — 대상: Node.js
- 원문: https://nodejs.org/en/feed/vulnerability.xml
- 추가 3줄 / 삭제 3줄 · diff: `runs/2026-12-10/diffs/nodejs-vuln-rss.diff` · 전체 텍스트: `state/latest/nodejs-vuln-rss.txt`

```text
<lastBuildDate>Thu, 10 Dec 2026 02:34:23 GMT</lastBuildDate>
<guid isPermaLink="false">/blog/vulnerability/december-2026-security-releases?1796774400000</guid>
<pubDate>Wed, 09 Dec 2026 00:00:00 GMT</pubDate>
```

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 3줄 / 삭제 3줄 · diff: `runs/2026-12-10/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| HIGH | </security/cve-2026-59331> CVE-2026-59331 | Spring Security | November 19, 2026 | 8 versions
| MEDIUM | </security/cve-2026-59351> CVE-2026-59351 | Spring Web Services | November 19, 2026 | 5 versions
| MEDIUM | </security/cve-2026-59363> CVE-2026-59363 | Spring Integration | November 19, 2026 | 7 versions
```

#### Laravel 보안 권고 (GitHub) (`laravel-ghsa`) — 대상: Laravel
- 원문: https://github.com/laravel/framework/security/advisories
- 추가 209줄 / 삭제 0줄 · diff: `runs/2026-12-10/diffs/laravel-ghsa.diff` · 전체 텍스트: `state/latest/laravel-ghsa.txt`
- 오늘 처음 본 식별자: GHSA-4829-mfp9-g3rr, GHSA-584h-q53v-xhgf, GHSA-95r9-r7qm-3h5q, GHSA-fm9p-5jp3-v552, GHSA-ghf7-h74p-xxrm, GHSA-mgcq-m6gm-6rf9

```text
{
"cve_id": null,
"cvss": {
"score": 4.7,
"vector_string": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:N"
},
"cwe_ids": [],
"description": "### Impact\r\n\r\n`Illuminate\\Http\\RedirectResponse::enforceSameOrigin()` validated the host, scheme and port of a redirect target using an RFC 3986 URL parser, but sent the original string in the `Location` header. Browsers parse that header using the WHATWG URL Standard, which treats a literal backslash as a forward slash in `http` and `https` URLs. A crafted target such as one with a backslash before an `@` could pass the same-origin check while the browser navigated to a different host. Applications that pass user-controlled input to `enforceSameOrigin()` could therefore be used for open redirects, for example in phishing.\r\n\r\n### Patches\r\n\r\nFixed in https://github.com/laravel/framework/pull/62802.",
"ghsa_id": "GHSA-fm9p-5jp3-v552",
"html_url": "https://github.com/laravel/framework/security/advisories/GHSA-fm9p-5jp3-v552",
"published_at": "2026-12-09T10:05:33Z",
"severity": "medium",
"summary": "Open redirect bypass in RedirectResponse::enforceSameOrigin() via backslash URL parser mismatch",
"updated_at": "2026-12-09T10:05:33Z",
"vulnerabilities": [
{
"package": {
"ecosystem": "composer",
"name": "laravel/framework"
},
"patched_versions": ">=12.76.0",
"vulnerable_functions": [],
"vulnerable_version_range": "<12.76.0"
},
{
```

#### Express 블로그 피드 (`express-feed`) — 대상: Express 및 미들웨어
- 원문: https://expressjs.com/feed
- 추가 32줄 / 삭제 125줄 · diff: `runs/2026-12-10/diffs/express-feed.diff` · 전체 텍스트: `state/latest/express-feed.txt`

```text
<rss version="2.0" xmlns:content="http://purl.org/rss/1.0/modules/content/" xmlns:dc="http://purl.org/dc/elements/1.1/">
<dc:creator>Efe Karasakal</dc:creator>
<dc:creator>Sebastian Beltran</dc:creator>
<dc:creator>Ulises Gascon</dc:creator>
<dc:creator>Express Security Team</dc:creator>
<dc:creator>Abdelrahman Awad</dc:creator>
<dc:creator>Ulises Gascon</dc:creator>
<dc:creator>Gavin Stuart</dc:creator>
<dc:creator>Ulises Gascon</dc:creator>
<dc:creator>Express Security Team</dc:creator>
<dc:creator>Ulises Gascon</dc:creator>
<dc:creator>Ulises Gascon</dc:creator>
<dc:creator>Ulises Gascon</dc:creator>
<dc:creator>Ulises Gascon</dc:creator>
<dc:creator>Sebastian Beltran</dc:creator>
<dc:creator>Ulises Gascon</dc:creator>
<dc:creator>Ulises Gascón</dc:creator>
<dc:creator>Ulises Gascón</dc:creator>
<dc:creator>Ulises Gascón</dc:creator>
<dc:creator>Ulises Gascón</dc:creator>
<dc:creator>Ulises Gascón</dc:creator>
<dc:creator>Ulises Gascón</dc:creator>
<dc:creator>Express Technical Committee</dc:creator>
<dc:creator>Express Technical Committee</dc:creator>
<dc:creator>Express Technical Committee</dc:creator>
```

#### Ruby 뉴스 피드 (`ruby-news`) — 대상: Ruby
- 원문: https://www.ruby-lang.org/en/feeds/news.rss
- 추가 3줄 / 삭제 3줄 · diff: `runs/2026-12-10/diffs/ruby-news.diff` · 전체 텍스트: `state/latest/ruby-news.txt`

```text
Ruby 4.1 introduces Ractor local GC, Windows support of YJIT, autoload_relative,
history from the previous bundled version that is Ruby 4.0.0 if it has GitHub
<p>Ruby 4.1 bundled RubyGems and Bundler version 4. see the following links for details.</p>
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 14줄 / 삭제 14줄 · diff: `runs/2026-12-10/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`
- 오늘 처음 본 식별자: CVE-2026-133289, CVE-2026-133291, CVE-2026-133292, CVE-2026-133298

```text
334 results
Microsoft Security Advisory CVE-2026-133298 | ASP.NET Core Denial of Service Vulnerability
.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#553 · Filter by author bribrothers opened on Dec 9, 2026
Microsoft Security Advisory CVE-2026-133292 | ASP.NET Core Denial of Service Vulnerability
.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#552 · Filter by author bribrothers opened on Dec 9, 2026
Microsoft Security Advisory CVE-2026-133291 | ASP.NET Core Denial of Service Vulnerability
.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#551 · Filter by author bribrothers opened on Dec 9, 2026
Microsoft Security Advisory CVE-2026-133289 | ASP.NET Core Denial of Service Vulnerability
.NET 10.0.NET 11.0Patch-TuesdaySecurity
dotnet/announcements#550 · Filter by author bribrothers opened on Dec 9, 2026
ProTip! What’s not been updated in a month: updated:<2026-11-10.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 142줄 / 삭제 482줄 · diff: `runs/2026-12-10/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: CVE-2026-18140, GHSA-8ffr-xgwf-xj56, RUSTSEC-2026-0661

```text
<updated>2026-12-09T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0661: Vulnerability in aws-smithy-json</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0661.html</id>
<updated>2026-12-09T12:00:00+00:00</updated>
<category term="denial-of-service"/>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0661.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0661: Vulnerability in aws-smithy-json"/>
<published>2026-12-09T12:00:00+00:00</published>
<summary xml:lang="en">aws-smithy-json: uncontrolled recursion in unknown-key skip path allows remote denial of service</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/aws-smithy-json/RUSTSEC-2026-0661.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/aws-smithy-json/RUSTSEC-2026-0661.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0661">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0661
</h1>
<span class="subtitle">
<p>aws-smithy-json: uncontrolled recursion in unknown-key skip path allows remote denial of service</p>
</span>
</header>
<dl>
```

#### nginx Security Advisories (`nginx-advisories`) — 대상: nginx
- 원문: https://raw.githubusercontent.com/nginx/nginx.org/main/xml/en/security_advisories.xml
- 추가 36줄 / 삭제 0줄 · diff: `runs/2026-12-10/diffs/nginx-advisories.diff` · 전체 텍스트: `state/latest/nginx-advisories.txt`
- 오늘 처음 본 식별자: CVE-2026-137663, CVE-2026-141128, CVE-2026-141132, CVE-2026-141133, CVE-2026-141135, CVE-2026-141138

```text
<item name="Use-after-free when discarding request body"
advisory="https://my.f5.com/manage/s/article/K000163952"
cve="2026-137663"
good="1.31.11+, 1.30.9+"
vulnerable="0.8.21-1.31.10">
</item>
<item name="Segmentation fault in TLS 1.3 keepalive connections"
advisory="https://my.f5.com/manage/s/article/K000163953"
cve="2026-141128"
good="1.31.11+, 1.30.9+"
vulnerable="1.13.0-1.31.10">
</item>
<item name="Buffer overflow when using underscores_in_headers"
advisory="https://my.f5.com/manage/s/article/K000163955"
cve="2026-141132"
good="1.31.11+, 1.30.9+"
vulnerable="1.23.0-1.31.10">
</item>
<item name="Memory disclosure via $document_root"
advisory="https://my.f5.com/manage/s/article/K000163956"
cve="2026-141133"
good="1.31.11+, 1.30.9+"
vulnerable="0.7.44-1.31.10">
</item>
<item name="Use-after-free in HTTP/3 with OCSP"
```

#### Apache HTTP Server 2.4 Vulnerabilities (`httpd-24`) — 대상: Apache httpd 2.4
- 원문: https://httpd.apache.org/security/vulnerabilities_24.html
- 추가 134줄 / 삭제 0줄 · diff: `runs/2026-12-10/diffs/httpd-24.diff` · 전체 텍스트: `state/latest/httpd-24.txt`
- 오늘 처음 본 식별자: CVE-2026-106165, CVE-2026-121991, CVE-2026-128881, CVE-2026-130807, CVE-2026-130902, CVE-2026-135118, CVE-2026-136280, CVE-2026-137827, CVE-2026-137884, CVE-2026-138782, CVE-2026-138785, CVE-2026-140065, CVE-2026-141404, CVE-2026-58577

```text
Fixed in Apache HTTP Server 2.4.72
Released 2026-12-09 · 14 CVEs: 1 critical, 4 important, 4 moderate, 5 low
<https://www.cve.org/CVERecord?id=CVE-2026-137827> CVE-2026-137827 (critical): mod_http2 RCE via host name lookups
<#CVE-2026-137827> ¶
Missing synchronization in mod_http2 in Apache HTTP Server 2.4.17 through 2.4.71 allows a remote attacker to corrupt heap memory and crash a child process, possibly leading to remote code execution, via concurrent HTTP/2 requests to a resource that requires a reverse DNS lookup of the client address. Only servers with HTTP/2 enabled in a configuration which performs reverse DNS lookups of the client address (such as "Require host" or "HostnameLookups On") are affected. All releases of mod_http2 from GitHub are affected by this issue.
Users are recommended to upgrade to version 2.4.72, which fixes this issue.
Acknowledgements: finder: Bartlomiej Dmitruk at striga.ai
| Report received | 2026-11-24
| fixed in 2.4.x by 2bdd1d8 (PR #1188) | 2026-12-09
| Update 2.4.72 released | 2026-12-09
| Affects | 2.4.17 through 2.4.71
<https://www.cve.org/CVERecord?id=CVE-2026-121991> CVE-2026-121991 (important): mod_ssl: use after free affecting ssl_callback_SSLVerify with per-directory SSLVerifyClient
<#CVE-2026-121991> ¶
Use after free in mod_ssl in Apache HTTP Server 2.4.26 through 2.4.71 allows a remote unauthenticated attacker to crash a child process, or to have an unverified client certificate accepted for the connection and so bypass access control based on the certificate's identity, via a client certificate sent after the HTTP/1.1 request that triggered a TLS 1.2 renegotiation or TLS 1.3 post-handshake authentication for a per-directory SSLVerifyClient has completed.
Acknowledgements:
finder: Aviral Srivastava
finder: Stephan Zeisberg (Security Research Labs)
| Reported to security team | 2026-10-27
| fixed in 2.4.x by 3223ae0 (PR #1187) | 2026-12-09
| Update 2.4.72 released | 2026-12-09
| Affects | 2.4.26 through 2.4.71
<https://www.cve.org/CVERecord?id=CVE-2026-130807> CVE-2026-130807 (important): mod_ssl UAF in connection shutdown with HTTP/2
<#CVE-2026-130807> ¶
Use after free in mod_ssl in Apache Software Foundation Apache HTTP Server 2.4.17 through 2.4.71 on all platforms allows an unauthenticated client to crash a child process or possibly execute arbitrary code via a TLS protocol error sent on an HTTP/2 connection while requests are in progress.
Acknowledgements:
```

#### Kubernetes Official CVE Feed (`k8s-cve-feed`) — 대상: Kubernetes
- 원문: https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json
- 추가 27줄 / 삭제 1줄 · diff: `runs/2026-12-10/diffs/k8s-cve-feed.diff` · 전체 텍스트: `state/latest/k8s-cve-feed.txt`
- 오늘 처음 본 식별자: CVE-2026-124275, CVE-2026-126533

```text
"updated_at": "2026-12-10T00:21:20Z"
"google_group_url": "https://groups.google.com/g/kubernetes-announce/search?q=CVE-2026-126533",
"issue_number": 144790
},
"content_text": "A security issue was discovered in Kubernetes where an authenticated user who can create resources and control Services, Pods, or Nodes may be able to obtain the kube-controller-manager garbage collector's service account token. The garbage collector can get, list, watch, update, patch, and delete any resource in the cluster, including Secrets in every namespace.\n\nThis issue has been rated **High** ([CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H), 8.8), and assigned **CVE-2026-126533**.\n\nThe issue is triggered by a crafted owner reference on an object the user creates. Setting owner references requires no permission beyond creating the object. The garbage collector looks up the owner named in that reference, and a crafted name can redirect the lookup to the pods, services, or nodes proxy subresource.\n\n### Am I vulnerable?\n\nCommon configurations are affected, including clusters created with kubeadm, which runs kube-controller-manager with `--use-service-account-credentials=true` so each controller uses its own service account token. A cluster is affected if it runs an affected version of kube-controller-manager.\n\nA cluster is not affected in any of the following cases:\n\n- the garbage collector is disabled\n- kube-controller-manager runs with `--use-service-account-credentials=false` and authenticates to the API server with a client certificate\n- kube-controller-manager cannot open network connections to anything other than the API server, such as pods, nodes, or internet-addressable destinations an attacker controls.\n\nComponents other than kube-controller-manager that pass user-controlled names or namespaces to the `k8s.io/client-go` metadata client should also update client-go.\n\n#### Affected Versions\n\n- kube-controller-manager v1.37.0 - v1.37.3\n- kube-controller-manager v1.36.0 - v1.36.7\n- kube-controller-manager <= v1.35.11\n- k8s.io/client-go v0.37.0 - v0.37.3, v0.36.0 - v0.36.7, <= v0.35.11\n\nThe affected code has been present since at least v1.12.0 (in `k8s.io/client-go` since v0.16.0), so unsupported versions are also affected.\n\n### How do I mitigate this vulnerability?\n\nUpgrade kube-controller-manager to a fixed version.\n\nPrior to upgrading, this vulnerability can be mitigated by rejecting owner references whose name is not a valid object name, using the ValidatingAdmissionPolicy below. A real owner reference always holds an object's `metadata.name`, which can never contain `/` or `%` or be `.` or `..`, so the policy should not block legitimate writes. The policy matches every resource and fails closed, so deploy the binding with `validationActions: [\"Audit\", \"Warn\"]` first and switch to `[\"Deny\"]` once no legitimate writes trip it.\n\n```yaml\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n name: restrict-ownerreference-names\nspec:\n failurePolicy: Fail\n matchConstraints:\n resourceRules:\n - apiGroups: [\"*\"]\n apiVersions: [\"*\"]\n operations: [\"CREATE\", \"UPDATE\"]\n resources: [\"*\"]\n validations:\n - expression: >-\n !has(object.metadata) || !has(object.metadata.ownerReferences) ||\n object.metadata.ownerReferences.all(o,\n !o.name.contains('/') && !o.name.contains('%') &&\n o.name != '.' && o.name != '..')\n message: \"ownerReferences[].name must be a valid object name (no '/', '%', '.', '..')\"\n---\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n name: restrict-ownerreference-names\nspec:\n policyName: restrict-ownerreference-names\n # Initially Audit/Warn, then switch to Deny\n validationActions: [\"Audit\", \"Warn\"]\n # validationActions: [\"Deny\"]\n```\n\nPrior to upgrading, proxy requests by the garbage collector can also be denied directly with the ValidatingAdmissionPolicy below. The garbage collector does not use proxy subresources in normal operation, so the policy can be deployed in `Deny` mode. It matches the garbage collector's and kube-controller-manager's identities to prevent token forwarding regardless of whether kube-controller-manager runs with `--use-service-account-credentials=true` or not.\n\n```yaml\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n name: deny-garbage-collector-proxy\nspec:\n failurePolicy: Fail\n matchConstraints:\n resourceRules:\n - apiGroups: [\"\"]\n apiVersions: [\"v1\"]\n operations: [\"CONNECT\"]\n resources: [\"pods/proxy\", \"services/proxy\", \"nodes/proxy\"]\n matchConditions:\n - name: garbage-collector\n expression: >-\n request.userInfo.username == 'system:serviceaccount:kube-system:generic-garbage-collector' ||\n request.userInfo.username == 'system:kube-controller-manager'\n validations:\n - expression: \"false\"\n message: \"the garbage collector does not use proxy subresources\"\n---\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n name: deny-garbage-collector-proxy\nspec:\n policyName: deny-garbage-collector-proxy\n validationActions: [\"Deny\"]\n```\n\n#### Fixed Versions\n\n- kube-controller-manager master - fixed by #144791\n- kube-controller-manager v1.37.4 - fixed by #144793\n- kube-controller-manager v1.36.8 - fixed by #144794\n- kube-controller-manager v1.35.12 - fixed by #144795\n- k8s.io/client-go v0.37.4, v0.36.8, v0.35.12\n\n**Fix impact:** none. The client-go metadata client now rejects names and namespaces that are not valid path segments, matching the dynamic client; valid object names are unaffected.\n\nTo upgrade, refer to the documentation: https://kubernetes.io/docs/tasks/administer-cluster/cluster-upgrade/\n\n### Detection\n\nIn the API server audit log, look for:\n\n- `pods/proxy` requests (`objectRef.subresource` of `proxy`) made by `system:serviceaccount:kube-system:generic-garbage-collector`, which the garbage collector does not make in normal operation.\n- `nodes/proxy` requests (`objectRef.subresource` of `proxy`) made by `system:serviceaccount:kube-system:generic-garbage-collector`, which the garbage collector does not make in normal operation.\n- `services/proxy` requests (`objectRef.subresource` of `proxy`) made by `system:serviceaccount:kube-system:generic-garbage-collector`, which the garbage collector does not make in normal operation.\n- Requests authenticated as `system:serviceaccount:kube-system:generic-garbage-collector` whose `sourceIPs` are not the kube-controller-manager hosts.\n\nThese requests are typically recorded at the `Metadata` audit level. For a JSON-lines audit log, this command lists the proxy requests:\n\n```\njq -c 'select(.user.username==\"system:serviceaccount:kube-system:generic-garbage-collector\" and .objectRef.subresource==\"proxy\") | {ts: .requestReceivedTimestamp, resource: .objectRef.resource, ns: .objectRef.namespace, name: .objectRef.name}' audit.log\n```\n\nOwner reference names containing `/` or `%` never refer to a real object, so their presence is a strong signal of an exploitation attempt. Any object can carry an owner reference, so a complete search for them means listing every resource type in the cluster. Audit logs show owner references only for writes logged with request bodies (`Request` level or higher); common audit policies log custom resources at the `Metadata` level, so these writes are not fully auditable.\n\nA disclosed token expires within one hour by default. If exploitation is suspected, review activity by that identity in the hour after each proxy request above, especially update, patch, and delete requests, and get or list requests on sensitive objects such as Secrets.\n\nIf you find evidence that this vulnerability has been exploited, please contact security@kubernetes.io\n\n#### Acknowledgements\n\nThis vulnerability was identified by OpenAI. Thanks to Chris Ayoub for reporting.\n\nThe issue was released and coordinated by Jeremy Rickard and Marko Mudrinić.\n\nThank You,\n\nMicah Hausler on behalf of the Kubernetes Security Response Committee\n\n<!-- labels -->\n/area security\n/kind bug\n/committee security-response\n/label official-cve-feed\n/sig api-machinery\n",
"date_published": "2026-12-08T16:28:27Z",
"external_url": "https://www.cve.org/cverecord?id=CVE-2026-126533",
"id": "CVE-2026-126533",
"status": "fixed",
"summary": "crafted owner references can disclose the garbage collector's service account token",
"url": "https://github.com/kubernetes/kubernetes/issues/144790"
},
{
"_kubernetes_io": {
"google_group_url": "https://groups.google.com/g/kubernetes-announce/search?q=CVE-2026-124275",
"issue_number": 144789
},
"content_text": "A security issue was discovered in Kubernetes where an authenticated user who can create or update a CustomResourceDefinition, and read its custom resources, may be able to execute arbitrary code as the kube-apiserver process.\n\nThis issue has been rated **High** ([CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:C/C:H/I:H/A:H), 8.0), and assigned **CVE-2026-124275**.\n\nRemote code execution as the kube-apiserver process has been confirmed. Exploitation to code execution depends on the exact kube-apiserver binary and CPU architecture. The same issue may also crash kube-apiserver, causing a denial of service, on any build.\n\n### Am I vulnerable?\n\nA cluster is affected if it runs an affected version of kube-apiserver and any user who should not have kube-apiserver-level access can create or update CustomResourceDefinitions.\n\nThe vulnerable code path is reached only through a CustomResourceDefinition whose `additionalPrinterColumns[].jsonPath` uses the JSONPath `range` keyword. A field that happens to be named `range`, such as `.spec.range`, is not affected. This command lists existing CustomResourceDefinitions with such columns, but will produce false positives if a legitimate field is named \"range\".\n\n```\nkubectl get crd -o json | jq -r '.items[] | select(any(.spec.versions[].additionalPrinterColumns[]?; .jsonPath | test(\"range\"))) | .metadata.name'\n```\n\nComponents that use `k8s.io/client-go/util/jsonpath` and share a parsed JSONPath across goroutines may also be affected and should update client-go.\n\n#### Affected Versions\n\n- kube-apiserver v1.37.0 - v1.37.3\n- kube-apiserver v1.36.0 - v1.36.7\n- kube-apiserver <= v1.35.11\n- k8s.io/client-go v0.37.0 - v0.37.3, v0.36.0 - v0.36.7, <= v0.35.11\n\nThe affected code has been present since v1.11, so unsupported versions are also affected.\n\n### How do I mitigate this vulnerability?\n\nUpgrade kube-apiserver to a fixed version.\n\nPrior to upgrading, this vulnerability can be mitigated by rejecting CustomResourceDefinitions whose `additionalPrinterColumns[].jsonPath` uses the `range` keyword, using the ValidatingAdmissionPolicy below. The policy rejects creation or update of any CustomResourceDefinition with such a column, so run the \"Am I vulnerable?\" command first to find and fix or remove existing CustomResourceDefinitions that it would block from being updated. Like the detection above, the policy rejects harmless columns that include a field named \"range\" like `.spec.range`.\n\n```yaml\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n name: disallow-crd-printer-column-range\nspec:\n failurePolicy: Fail\n matchConstraints:\n resourceRules:\n - apiGroups: [\"apiextensions.k8s.io\"]\n apiVersions: [\"v1\"]\n operations: [\"CREATE\", \"UPDATE\"]\n resources: [\"customresourcedefinitions\"]\n validations:\n - expression: >-\n object.spec.versions.all(v,\n !has(v.additionalPrinterColumns) ||\n v.additionalPrinterColumns.all(c,\n !c.jsonPath.contains('range')\n )\n )\n message: \"additionalPrinterColumns[].jsonPath must not contain 'range'\"\n---\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n name: disallow-crd-printer-column-range\nspec:\n policyName: disallow-crd-printer-column-range\n validationActions: [\"Deny\"]\n```\n\n#### Fixed Versions\n\n- kube-apiserver master - fixed by #144792\n- kube-apiserver v1.37.4 - fixed by #144796\n- kube-apiserver v1.36.8 - fixed by #144797\n- kube-apiserver v1.35.12 - fixed by #144798\n- k8s.io/client-go v0.37.4, v0.36.8, v0.35.12\n\n**Fix impact:** none. The fix has no behavior change.\n\nTo upgrade, refer to the documentation: https://kubernetes.io/docs/tasks/administer-cluster/cluster-upgrade/\n\n### Detection\n\nThere is no known reliable signature for exploitation. The triggering traffic is concurrent Table-format reads of custom resources, which may be indistinguishable from normal client and controller traffic. Recovered panics in kube-apiserver logs, or kube-apiserver restarts, may accompany failed attempts, but a successful attempt may produce neither. To check whether the preconditions exist, use the command in \"Am I vulnerable?\" above, and review audit logs for creation or update of CustomResourceDefinitions whose `additionalPrinterColumns[].jsonPath` contains the `range` string.\n\nIf you find evidence that this vulnerability has been exploited, please contact security@kubernetes.io\n\n#### Acknowledgements\n\nThis vulnerability was identified by OpenAI. Thanks to Chris Ayoub for reporting.\n\nThe issue was released and coordinated by Jeremy Rickard and Marko Mudrinić.\n\nThank You,\n\nMicah Hausler on behalf of the Kubernetes Security Response Committee\n\n<!-- labels -->\n/area security\n/kind bug\n/committee security-response\n/label official-cve-feed\n/sig api-machinery\n/area apiserver\n",
"date_published": "2026-12-08T16:28:26Z",
"external_url": "https://www.cve.org/cverecord?id=CVE-2026-124275",
"id": "CVE-2026-124275",
"status": "fixed",
"summary": "kube-apiserver remote code execution via data race",
"url": "https://github.com/kubernetes/kubernetes/issues/144789"
},
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- CVE-2026-106165: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-121991: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- **CVE-2026-124275** HIGH 8.0 · kube-apiserver remote code execution via data race · 영향: Kubernetes/kube-apiserver: 1.37.0 ~ <1.37.4, 1.36.0 ~ <1.36.8, 1.35.0 ~ <1.35.12, 1.11.0 ~ <1.35.0; Kubernetes/client-go: 0.37.0 ~ <0.37.4, 0.36.0 ~ <0.36.8, 0.35.0 ~ <0.35.12, <0.35.0
- **CVE-2026-126533** HIGH 8.8 · crafted owner references can disclose the garbage collector's service account token · 영향: Kubernetes/kube-controller-manager: 1.37.0 ~ <1.37.4, 1.36.0 ~ <1.36.8, 1.35.0 ~ <1.35.12, 1.12.0 ~ <1.35.0; Kubernetes/client-go: 0.37.0 ~ <0.37.4, 0.36.0 ~ <0.36.8, 0.35.0 ~ <0.35.12, 0.16.0 ~ <0.35.0
- CVE-2026-128881: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-130807: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-130902: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- **CVE-2026-133289** HIGH 7.5 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-133291** MEDIUM 5.3 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- **CVE-2026-133292** HIGH 7.5 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/Microsoft.AspNetCore.Mvc.NewtonsoftJson: 1.0.0 ~ <10.0.16
- **CVE-2026-133298** HIGH 7.5 · ASP.NET Core Denial of Service Vulnerability · 영향: Microsoft/.NET 10.0 installed on Linux: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Mac OS: 10.0.0 ~ <10.0.16; Microsoft/.NET 10.0 installed on Windows: 10.0.0 ~ <10.0.16; Microsoft/.NET 11.0 installed on Linux: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Mac OS: 11.0.0-preview.1 ~ <11.0.1; Microsoft/.NET 11.0 installed on Windows: 11.0.0-preview.1 ~ <11.0.1
- CVE-2026-135118: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-136280: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- **CVE-2026-137663** MEDIUM 6.9 · NGINX ngx_http_core_module vulnerability · 영향: F5/NGINX Open Source: 1.31.0 ~ <1.31.11, 1.30.0 ~ <1.30.9, 0.8.21 ~ <*; F5/NGINX Plus: 37.1.0 ~ <37.3.2.1, 37.0.0 ~ <37.0.10.1, R36 ~ <*, R35 ~ <*, R34 ~ <*, R33 ~ <*
- CVE-2026-137827: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-137884: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-138782: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-138785: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-140065: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- **CVE-2026-141128** MEDIUM 6.9 · NGINX ngx_http_core_module vulnerability · 영향: F5/NGINX Open Source: 1.31.0 ~ <1.31.11, 1.30.0 ~ <1.30.9, 1.13.0 ~ <*; F5/NGINX Plus: 37.1.0 ~ <37.3.2.1, 37.0.0 ~ <37.0.10.1, R36 ~ <*, R35 ~ <*, R34 ~ <*, R33 ~ <*
- **CVE-2026-141132** MEDIUM 6.9 · NGINX ngx_http_core_module vulnerability · 영향: F5/NGINX Open Source: 1.31.0 ~ <1.31.11, 1.30.0 ~ <1.30.9, 1.23.0 ~ <*; F5/NGINX Plus: 37.1.0.1 ~ <37.3.2.1, 37.0.0.1 ~ <37.0.10.1, R36 ~ <*, R35 ~ <*, R34 ~ <*, R33 ~ <*
- **CVE-2026-141133** MEDIUM 6.9 · NGINX ngx_http_core_module vulnerability · 영향: F5/NGINX Open Source: 1.31.0 ~ <1.31.11, 1.30.0 ~ <1.30.9, 0.7.44 ~ <*; F5/NGINX Plus: 37.1.0.1 ~ <37.3.2.1, 37.0.0.1 ~ <37.0.10.1, R36 ~ <*, R35 ~ <*, R34 ~ <*, R33 ~ <*
- **CVE-2026-141135** MEDIUM 6.9 · NGINX ngx_http_core_module vulnerability · 영향: F5/NGINX Open Source: 1.31.0 ~ <1.31.11, 1.30.0 ~ <1.30.9, 1.25.0 ~ <*; F5/NGINX Plus: 37.1.0.1 ~ <37.3.2.1, 37.0.0.1 ~ <37.0.10.1, R36 ~ <*, R35 ~ <*, R34 ~ <*, R33 ~ <*
- **CVE-2026-141138** MEDIUM 4.8 · NGINX ngx_http_mp4_module vulnerability · 영향: F5/NGINX Open Source: 1.31.0 ~ <1.31.11, 1.30.0 ~ <1.30.9, 1.21.4 ~ <*; F5/NGINX Plus: 37.1.0.1 ~ <37.3.2.1, 37.0.0.1 ~ <37.0.10.1, R36 ~ <*, R35 ~ <*, R34 ~ <*, R33 ~ <*
- CVE-2026-141404: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- **CVE-2026-18140** HIGH 8.7 · Uncontrolled recursion in the aws-smithy-json unknown-key skip path allows unauthenticated remote denial of service in smithy-rs generated servers · 영향: AWS/aws-smithy-json: 0.32.0 ~ <=0.62.6
- CVE-2026-58577: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Symfony Security Advisories (`symfony-advisories`), Express Security Updates (`express-security-updates`), Django Security Archive (`django-security`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Next.js 보안 권고, Python security-announce, Rails Security Announcements, Go Vulnerability Database, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.08 · 전체 1815건 · 최근 7일 신규 5건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-07 | CVE-2026-145693 | Microsoft / Exchange Server | - | Unknown | 2026-12-10 |
| 2026-12-04 | CVE-2026-139934 | Microsoft / Azure API Management (APIM) | - | Unknown | 2026-12-07 |
| 2026-12-04 | CVE-2026-80325 | Ping Identity / PingIDM | - | Unknown | 2026-12-07 |
| 2026-12-04 | CVE-2026-80326 | Ping Identity / PingIDM | - | Unknown | 2026-12-07 |
| 2026-12-03 | CVE-2026-87887 | Acronis / Acronis Backup | - | Unknown | 2026-12-17 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-08T20:43:43.265Z ~ 2026-12-10T02:24:14.474Z · 새 CVE 1663건 · 감시 제품 해당 31건 · 기준 통과 4건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

### 인벤토리 제품

- **CVE-2026-143948** [Node.js] CVSS 7.5 (인벤토리 제품) · Node.js is vulnerable to a denial of service via a PEM public key with encryption headers that makes crypto prompt for a pass phrase
  - 영향 범위(공식 레코드): nodejs/node: 0.0.0 ~ <22.24.0, 23.0.0 ~ <24.24.0, 25.0.0 ~ <26.15.0 · https://www.cve.org/CVERecord?id=CVE-2026-143948
- **CVE-2026-143941** [Node.js] CVSS 7.5 (인벤토리 제품) · Node.js is vulnerable to a use-after-free in HTTP/2 respondWithFD() via a stream reset during an in-flight file read
  - 영향 범위(공식 레코드): nodejs/node: 0.0.0 ~ <22.24.0, 23.0.0 ~ <24.24.0, 25.0.0 ~ <26.15.0 · https://www.cve.org/CVERecord?id=CVE-2026-143941
- **CVE-2026-143942** [Node.js] CVSS 7.5 (인벤토리 제품) · Node.js is vulnerable to mTLS client identity impersonation via TLS 1.2 renegotiation leaving socket.authorized set
  - 영향 범위(공식 레코드): nodejs/node: 0.0.0 ~ <22.24.0, 23.0.0 ~ <24.24.0, 25.0.0 ~ <26.15.0 · https://www.cve.org/CVERecord?id=CVE-2026-143942
- **CVE-2026-143943** [Node.js] CVSS 7.4 (인벤토리 제품) · Node.js is vulnerable to TLS server identity spoofing via a bracketed IPv6 hostname matched against DNS SANs
  - 영향 범위(공식 레코드): nodejs/node: 0.0.0 ~ <22.24.0, 23.0.0 ~ <24.24.0, 25.0.0 ~ <26.15.0 · https://www.cve.org/CVERecord?id=CVE-2026-143943

기준 미달(보고 안 함) 제품별 건수: Node.js 13, nginx 11, glibc 3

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

**새로 생김 (기준 2026-12-09 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 1개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- minimatch 11.0.9 → 11.0.10 · 최고 CVSS 3.7 · 권고 1건 · CVE-2026-141514

