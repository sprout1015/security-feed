# 보안 수집 요약 — 2026-12-12

수집 시각: 2026-12-12T05:49+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 6개 · 새 KEV 4건 (CVE-2026-136858, CVE-2026-147577, CVE-2026-0342, CVE-2026-105519) · 레이더 대상 CVE 1건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Opus — 레이더 기준 통과 CVE: CVE-2026-123885 (Spring Tools for Eclipse 대응 규칙 없음)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 6 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 4줄 / 삭제 4줄 · diff: `runs/2026-12-12/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| HIGH | </security/cve-2026-59330> CVE-2026-59330 | Spring Security | November 19, 2026 | 4 versions
| MEDIUM | </security/cve-2026-59351> CVE-2026-59351 | Spring Web Services | November 19, 2026 | 5 versions
| HIGH | </security/cve-2026-59361> CVE-2026-59361 | Spring AI | November 19, 2026 | 4 versions
| MEDIUM | </security/cve-2026-59349> CVE-2026-59349 | Spring Web Services | November 19, 2026 | 5 versions
```

#### Python security-announce (`python-security-announce`) — 대상: CPython, pip
- 원문: https://mail.python.org/archives/list/security-announce@python.org/feed/
- 추가 18줄 / 삭제 23줄 · diff: `runs/2026-12-12/diffs/python-security-announce.diff` · 전체 텍스트: `state/latest/python-security-announce.txt`
- 오늘 처음 본 식별자: CVE-2026-147483

```text
<lastBuildDate>Fri, 11 Dec 2026 14:51:15 +0000</lastBuildDate>
<item>
<title>[Security-announce][CVE-2026-147483] http.client accepts responses with conflicting Content-Lengths, enabling response splitting</title>
<link>https://mail.python.org/archives/list/security-announce@python.org/message/X3R3LMCLLUDSVPKLENUMK3S27M2NHJ3L/</link>
<description>There is a MEDIUM severity vulnerability affecting CPython.
When http.client parsed a server response with multiple Content-Length
headers, it arbitrarily chose one to accept. This could enable response
splitting attacks if the client is behind a proxy or similarly deployed.
Please see the linked CVE ID for the latest information on affected
versions:
* <https://www.cve.org/CVERecord?id=CVE-2026-147483>
* <https://github.com/python/cpython/issues/163335>
* <https://github.com/python/cpython/pull/163346>
</description>
<author>brett.smith＠python.org (Brett Smith)</author>
<pubDate>Fri, 11 Dec 2026 14:51:15 +0000</pubDate>
<guid>https://mail.python.org/archives/list/security-announce@python.org/message/X3R3LMCLLUDSVPKLENUMK3S27M2NHJ3L/</guid>
</item>
```

#### Go Vulnerability Database (`go-vulndb`) — 대상: Go
- 원문: https://vuln.go.dev/index/vulns.json
- 추가 554줄 / 삭제 23줄 · diff: `runs/2026-12-12/diffs/go-vulndb.diff` · 전체 텍스트: `state/latest/go-vulndb.txt`
- 오늘 처음 본 식별자: CVE-2026-102748, CVE-2026-102941, CVE-2026-135388, CVE-2026-135389, CVE-2026-135390, CVE-2026-135391, CVE-2026-135392, CVE-2026-135393, CVE-2026-137181, CVE-2026-142651, CVE-2026-144418, CVE-2026-144419, CVE-2026-144420, CVE-2026-144421, CVE-2026-145236, CVE-2026-145237, CVE-2026-145238, CVE-2026-145239, CVE-2026-145240, CVE-2026-145364, CVE-2026-145366, CVE-2026-145367, CVE-2026-145368, CVE-2026-145369, CVE-2026-145370, CVE-2026-145371, CVE-2026-145372, CVE-2026-58250, CVE-2026-64858, CVE-2026-65840, CVE-2026-68548, CVE-2026-81193, CVE-2026-81492, CVE-2026-92542, CVE-2026-97044, CVE-2026-97047, CVE-2026-97048, CVE-2026-97049, CVE-2026-97050, CVE-2026-97053, GHSA-2cq8-f6vp-3rjq, GHSA-2crx-44xc-8wq7, GHSA-2mj8-7fmf-pr7x, GHSA-2mwr-p8j5-rm33, GHSA-3694-mrpw-f8vq, GHSA-374v-j3m9-frpm, GHSA-3fr7-6qfr-v7p8, GHSA-3g5q-cfh2-cq67, GHSA-4h7c-rcfg-mqmw, GHSA-4w3g-jfj2-cw2q, GHSA-4whp-jx7j-xvrm, GHSA-5hj8-q7fv-qrj6, GHSA-635j-qv98-9275, GHSA-637h-v79h-mvqf, GHSA-66r8-42f7-4q74, GHSA-6m9p-4h64-m6vh, GHSA-6mp9-8xrw-74r4, GHSA-6ppq-9x26-5r92, GHSA-6v6c-4cxg-cc93, GHSA-7c2r-jhm9-43vf, GHSA-7m6f-j3gp-2r53, GHSA-7p2q-4xvg-vxc6, GHSA-7vw6-2xxx-fch6, GHSA-8jw7-82jp-wr2c, GHSA-8r27-mm5g-38ww, GHSA-92r4-rpw3-7cwm, GHSA-94hp-7c48-x2x3, GHSA-953h-535j-jg2v, GHSA-955h-xwp6-26x3, GHSA-9gqj-583v-mpqp, GHSA-cqhp-ggp7-58qj, GHSA-cv23-7vc5-jfh7, GHSA-cx3c-rmcx-ff35, GHSA-cxwg-46mx-q8hf, GHSA-f965-f62m-c42m, GHSA-g435-phf9-7g5m, GHSA-gf6w-6mxv-5fj4, GHSA-hhpj-h56m-9f2p, GHSA-hrpp-p4fc-wwf8, GHSA-j6qf-3m9c-vwj3, GHSA-j8gq-92xf-382c, GHSA-jjv7-h974-mjch, GHSA-jm57-r6vj-mwg9, GHSA-jp25-wc3w-p9xp, GHSA-mgcc-cww5-fp2q, GHSA-q8r2-h7c5-29vp, GHSA-qhrp-hfff-vphr, GHSA-qj98-gp63-54xj, GHSA-qm2r-qg5g-crr3, GHSA-qm8v-g4f9-qhjx, GHSA-qpgj-64qg-5m4r, GHSA-r48v-r4vw-h9v8, GHSA-r567-vfff-9c27, GHSA-r73q-gwx2-fpxm, GHSA-rqrp-8cg2-5958, GHSA-rr2c-p22p-6r9r, GHSA-vf52-ppm4-c35w, GHSA-vm84-8c4p-64hx, GHSA-vv4x-5gvr-chh8, GHSA-vvm8-gf78-28g4, GHSA-vwc3-94w5-r373, GHSA-vxjw-gv4f-vq58, GHSA-w44g-8m76-8gc5, GHSA-whqv-f44h-wm92, GHSA-x27v-cqwr-28jx, GO-2026-6793, GO-2026-6803, GO-2026-6808, GO-2026-6810, GO-2026-6811, GO-2026-6812, GO-2026-6813, GO-2026-6814, GO-2026-6815, GO-2026-6816, GO-2026-6817, GO-2026-6818, GO-2026-6819, GO-2026-6820, GO-2026-6821, GO-2026-6822, GO-2026-6823, GO-2026-6824, GO-2026-7037, GO-2026-7038, GO-2026-7039, GO-2026-7040, GO-2026-7041, GO-2026-7042, GO-2026-7043, GO-2026-7044, GO-2026-7045, GO-2026-7046, GO-2026-7047, GO-2026-7048, GO-2026-7049, GO-2026-7050, GO-2026-7051, GO-2026-7052, GO-2026-7053, GO-2026-7055, GO-2026-7056, GO-2026-7057, GO-2026-7058, GO-2026-7066, GO-2026-7067, GO-2026-7068, GO-2026-7069, GO-2026-7070, GO-2026-7071, GO-2026-7072, GO-2026-7073, GO-2026-7074, GO-2026-7075, GO-2026-7076, GO-2026-7077, GO-2026-7078, GO-2026-7079, GO-2026-7080, GO-2026-7081, GO-2026-7082, GO-2026-7083, GO-2026-7084, GO-2026-7085, GO-2026-7086, GO-2026-7087, GO-2026-7088, GO-2026-7089, GO-2026-7090, GO-2026-7091, GO-2026-7092, GO-2026-7093, GO-2026-7094, GO-2026-7095, GO-2026-7098, GO-2026-7099

```text
"modified": "2026-12-09T23:03:08Z"
"modified": "2026-12-09T23:03:08Z"
"modified": "2026-12-09T23:03:08Z"
"modified": "2026-12-09T23:03:08Z"
"modified": "2026-12-09T23:03:08Z"
"modified": "2026-12-09T23:03:08Z"
"modified": "2026-12-10T21:46:02Z"
"modified": "2026-12-09T23:03:08Z"
"modified": "2026-12-09T23:03:08Z"
"modified": "2026-12-09T19:11:13Z"
"modified": "2026-12-09T19:11:26Z"
"modified": "2026-12-09T23:02:18Z"
"modified": "2026-12-09T23:02:18Z"
"modified": "2026-12-09T23:02:18Z"
"modified": "2026-12-09T23:02:18Z"
"modified": "2026-12-09T23:02:18Z"
"modified": "2026-12-09T23:02:18Z"
"CVE-2026-102748",
"GHSA-qj98-gp63-54xj"
],
"id": "GO-2026-6793",
"modified": "2026-12-09T23:02:18Z"
},
{
"aliases": [
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-12/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-11.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 128줄 / 삭제 135줄 · diff: `runs/2026-12-12/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: GHSA-ccjf-58vf-f66c, RUSTSEC-2026-0672

```text
<updated>2026-12-11T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0672: Vulnerability in oxml</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0672.html</id>
<updated>2026-12-11T12:00:00+00:00</updated>
<category term="denial-of-service"/>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0672.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0672: Vulnerability in oxml"/>
<published>2026-12-11T12:00:00+00:00</published>
<summary xml:lang="en">Denial of service through DTD entity references</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/oxml/RUSTSEC-2026-0672.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/oxml/RUSTSEC-2026-0672.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0672">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0672
</h1>
<span class="subtitle">
<p>Denial of service through DTD entity references</p>
</span>
</header>
<dl>
```

#### Kubernetes Official CVE Feed (`k8s-cve-feed`) — 대상: Kubernetes
- 원문: https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json
- 추가 2줄 / 삭제 2줄 · diff: `runs/2026-12-12/diffs/k8s-cve-feed.diff` · 전체 텍스트: `state/latest/k8s-cve-feed.txt`

```text
"updated_at": "2026-12-11T10:28:58Z"
"content_text": "A security issue was discovered in Kubernetes where an authenticated user who can create resources and control Services, Pods, or Nodes may be able to obtain the kube-controller-manager garbage collector's service account token. The garbage collector can get, list, watch, update, patch, and delete any resource in the cluster, including Secrets in every namespace.\n\nThis issue has been rated **High** ([CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H), 8.8), and assigned **CVE-2026-126533**.\n\nThe issue is triggered by a crafted owner reference on an object the user creates. Setting owner references requires no permission beyond creating the object. The garbage collector looks up the owner named in that reference, and a crafted name can redirect the lookup to the pods, services, or nodes proxy subresource.\n\n### Am I vulnerable?\n\nCommon configurations are affected, including clusters created with kubeadm, which runs kube-controller-manager with `--use-service-account-credentials=true` so each controller uses its own service account token. A cluster is affected if it runs an affected version of kube-controller-manager.\n\nA cluster is not affected in any of the following cases:\n\n- the garbage collector is disabled\n- kube-controller-manager runs with `--use-service-account-credentials=false` and authenticates to the API server with a client certificate\n- kube-controller-manager cannot open network connections to anything other than the API server, such as pods, nodes, or internet-addressable destinations an attacker controls.\n\nComponents other than kube-controller-manager that pass user-controlled names or namespaces to the `k8s.io/client-go` metadata client should also update client-go.\n\n#### Affected Versions\n\n- kube-controller-manager v1.37.0 - v1.37.3\n- kube-controller-manager v1.36.0 - v1.36.7\n- kube-controller-manager <= v1.35.11\n- k8s.io/client-go v0.37.0 - v0.37.3, v0.36.0 - v0.36.7, <= v0.35.11\n\nThe affected code has been present since at least v1.12.0 (in `k8s.io/client-go` since v0.16.0), so unsupported versions are also affected.\n\n### How do I mitigate this vulnerability?\n\nUpgrade kube-controller-manager to a fixed version.\n\nPrior to upgrading, this vulnerability can be mitigated by rejecting owner references whose name is not a valid object name, using the ValidatingAdmissionPolicy below. A real owner reference always holds an object's `metadata.name`, which can never contain `/` or `%` or be `.` or `..`, so the policy should not block legitimate writes. The policy matches every resource and fails closed, so deploy the binding with `validationActions: [\"Audit\", \"Warn\"]` first and switch to `[\"Deny\"]` once no legitimate writes trip it.\n\n```yaml\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n name: restrict-ownerreference-names\nspec:\n failurePolicy: Fail\n matchConstraints:\n resourceRules:\n - apiGroups: [\"*\"]\n apiVersions: [\"*\"]\n operations: [\"CREATE\", \"UPDATE\"]\n resources: [\"*/*\"] # 2026/12/10 update: an earlier version incorrectly had [\"*\"] \n validations:\n - expression: >-\n !has(object.metadata) || !has(object.metadata.ownerReferences) ||\n object.metadata.ownerReferences.all(o,\n !o.name.contains('/') && !o.name.contains('%') &&\n o.name != '.' && o.name != '..')\n message: \"ownerReferences[].name must be a valid object name (no '/', '%', '.', '..')\"\n---\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n name: restrict-ownerreference-names\nspec:\n policyName: restrict-ownerreference-names\n # Initially Audit/Warn, then switch to Deny\n validationActions: [\"Audit\", \"Warn\"]\n # validationActions: [\"Deny\"]\n```\n_2026/12/10 update: the initial VAP incorrectly had `resources: [\"*\"]`, which missed subresources and potential edits of owner references. Thanks to Pushkar J. for reporting_\n\nPrior to upgrading, proxy requests by the garbage collector can also be denied directly with the ValidatingAdmissionPolicy below. The garbage collector does not use proxy subresources in normal operation, so the policy can be deployed in `Deny` mode. It matches the garbage collector's and kube-controller-manager's identities to prevent token forwarding regardless of whether kube-controller-manager runs with `--use-service-account-credentials=true` or not.\n\n```yaml\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n name: deny-garbage-collector-proxy\nspec:\n failurePolicy: Fail\n matchConstraints:\n resourceRules:\n - apiGroups: [\"\"]\n apiVersions: [\"v1\"]\n operations: [\"CONNECT\"]\n resources: [\"pods/proxy\", \"services/proxy\", \"nodes/proxy\"]\n matchConditions:\n - name: garbage-collector\n expression: >-\n request.userInfo.username == 'system:serviceaccount:kube-system:generic-garbage-collector' ||\n request.userInfo.username == 'system:kube-controller-manager'\n validations:\n - expression: \"false\"\n message: \"the garbage collector does not use proxy subresources\"\n---\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n name: deny-garbage-collector-proxy\nspec:\n policyName: deny-garbage-collector-proxy\n validationActions: [\"Deny\"]\n```\n\n#### Fixed Versions\n\n- kube-controller-manager master - fixed by #144791\n- kube-controller-manager v1.37.4 - fixed by #144793\n- kube-controller-manager v1.36.8 - fixed by #144794\n- kube-controller-manager v1.35.12 - fixed by #144795\n- k8s.io/client-go v0.37.4, v0.36.8, v0.35.12\n\n**Fix impact:** none. The client-go metadata client now rejects names and namespaces that are not valid path segments, matching the dynamic client; valid object names are unaffected.\n\nTo upgrade, refer to the documentation: https://kubernetes.io/docs/tasks/administer-cluster/cluster-upgrade/\n\n### Detection\n\nIn the API server audit log, look for:\n\n- `pods/proxy` requests (`objectRef.subresource` of `proxy`) made by `system:serviceaccount:kube-system:generic-garbage-collector`, which the garbage collector does not make in normal operation.\n- `nodes/proxy` requests (`objectRef.subresource` of `proxy`) made by `system:serviceaccount:kube-system:generic-garbage-collector`, which the garbage collector does not make in normal operation.\n- `services/proxy` requests (`objectRef.subresource` of `proxy`) made by `system:serviceaccount:kube-system:generic-garbage-collector`, which the garbage collector does not make in normal operation.\n- Requests authenticated as `system:serviceaccount:kube-system:generic-garbage-collector` whose `sourceIPs` are not the kube-controller-manager hosts.\n\nThese requests are typically recorded at the `Metadata` audit level. For a JSON-lines audit log, this command lists the proxy requests:\n\n```\njq -c 'select(.user.username==\"system:serviceaccount:kube-system:generic-garbage-collector\" and .objectRef.subresource==\"proxy\") | {ts: .requestReceivedTimestamp, resource: .objectRef.resource, ns: .objectRef.namespace, name: .objectRef.name}' audit.log\n```\n\nOwner reference names containing `/` or `%` never refer to a real object, so their presence is a strong signal of an exploitation attempt. Any object can carry an owner reference, so a complete search for them means listing every resource type in the cluster. Audit logs show owner references only for writes logged with request bodies (`Request` level or higher); common audit policies log custom resources at the `Metadata` level, so these writes are not fully auditable.\n\nA disclosed token expires within one hour by default. If exploitation is suspected, review activity by that identity in the hour after each proxy request above, especially update, patch, and delete requests, and get or list requests on sensitive objects such as Secrets.\n\nIf you find evidence that this vulnerability has been exploited, please contact security@kubernetes.io\n\n#### Acknowledgements\n\nThis vulnerability was identified by OpenAI. Thanks to Chris Ayoub for reporting.\n\nThe issue was released and coordinated by Jeremy Rickard and Marko Mudrinić.\n\nThank You,\n\nMicah Hausler on behalf of the Kubernetes Security Response Committee\n\n<!-- labels -->\n/area security\n/kind bug\n/committee security-response\n/label official-cve-feed\n/sig api-machinery\n",
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2026-102748** CRITICAL 9.2 · Dgraph: Zero Unauthenticated HTTP Admin removeNode Denial of Service · 영향: dgraph-io/dgraph: < 25.4.0
- **CVE-2026-102941** HIGH 7.5 · gomarkdown/markdown IsSafeURL panics on short URLs · 영향: gomarkdown/markdown: < 0.0.0-20260724235538-61af6e1e6971
- **CVE-2026-135388** CRITICAL 9.1 · Pion DTLS: DTLS handshake signature scheme confusion allows peer impersonation · 영향: pion/dtls: >= 3.0.0, < 3.1.13, >= 2.0.0, <= 2.2.12
- **CVE-2026-135389** CRITICAL 9.1 · Pion DTLS: Client authentication bypass through premature DTLS 1.2 session caching · 영향: pion/dtls: >= 2.1.0, <= 2.2.12, >= 3.0.0, < 3.1.14
- **CVE-2026-135390** HIGH 7.4 · Pion DTLS: Client authentication bypass when client and server connections share a session store · 영향: pion/dtls: >= 2.1.0, <= 2.2.12, >= 3.0.0, < 3.1.14
- **CVE-2026-135391** MEDIUM 6.9 · Pion DTLS: Oversized peer RSA keys allow excessive CPU consumption during DTLS handshakes · 영향: pion/dtls: >= 3.0.0, < 3.1.13, >= 2.0.0, <= 2.2.12
- **CVE-2026-135392** HIGH 8.7 · Pion DTLS: Unbounded handshake cache allows remote memory exhaustion · 영향: pion/dtls: >= 3.0.0, < 3.1.13, >= 2.1.4, <= 2.2.12
- **CVE-2026-135393** MEDIUM 6.9 · Pion DTLS: Repeated client certificate verification allows excessive CPU consumption during DTLS handshakes · 영향: pion/dtls: >= 1.2.2, <= 1.5.4, >= 2.0.0, <= 2.2.12, >= 3.0.0, < 3.1.13
- **CVE-2026-137181** HIGH 7.1 · OpenFGA: Request timeouts can cause OpenFGA to grant unauthorized access · 영향: openfga/openfga: >= 1.10.3, < 1.23.0
- **CVE-2026-142651** HIGH 8.6 · WhoDB: Unauthenticated host file read through forged profile trust · 영향: clidey/whodb: >= 0.47.0, < 0.134.0
- **CVE-2026-144418** MEDIUM 6.8 · Istio: BackendTLSPolicy fails open to plaintext on sidecars when its CA reference is unresolved · 영향: istio/istio: >= 1.29.0, < 1.29.7, >= 1.30.0, < 1.30.4, >= 1.31.0, < 1.31.1
- **CVE-2026-144419** HIGH 7.4 · Istio: AuthorizationPolicy method rules are bypassed over HTTP/2 by changing the method case · 영향: istio/istio: >= 1.29.0, < 1.29.9, >= 1.30.0, < 1.30.6, >= 1.31.0, < 1.31.2
- **CVE-2026-144420** HIGH 7.7 · Istio: istiod crash (DoS) when a ServiceEntry claims an IP-addressed waypoint's address · 영향: istio/istio: >= 1.29.0, < 1.29.9, >= 1.30.0, < 1.30.6, >= 1.31.0, < 1.31.2
- **CVE-2026-144421** MEDIUM 6.3 · Istio: istiod crash via AuthorizationPolicy with empty to or from entry in ambient mode · 영향: istio/istio: >= 1.30.0, < 1.30.8, >= 1.31.0, < 1.31.4
- **CVE-2026-145236** MEDIUM 6.5 · Istio: AuthorizationPolicy conditions on request.headers[:authority] are bypassed by changing the host case · 영향: istio/istio: >= 1.30.0, < 1.30.8, >= 1.31.0, < 1.31.4
- **CVE-2026-145237** MEDIUM 6.3 · Istio: Cross-cluster secret disclosure via spoofed CLUSTER_ID in multicluster istiod · 영향: istio/istio: >= 1.30.0, < 1.30.8, >= 1.31.0, < 1.31.4
- **CVE-2026-145238** HIGH 7.7 · Istio: istiod crash (DoS) via istio.io/debug XDS request with a malformed resource name · 영향: istio/istio: >= 1.30.0, < 1.30.8, >= 1.31.0, < 1.31.4
- **CVE-2026-145239** MEDIUM 5.6 · Istio: AuthorizationPolicy ipBlocks, notIpBlocks and source.ip not enforced on waypoints and sidecar HBONE inbound · 영향: istio/istio: >= 1.30.0, < 1.30.8, >= 1.31.0, < 1.31.4
- **CVE-2026-145240** HIGH 7.4 · Istio: Sidecar TPROXY mode: mTLS/AuthorizationPolicy bypass via stale conntrack entry · 영향: istio/istio: >= 1.30.0, < 1.30.8, >= 1.31.0, < 1.31.4
- **CVE-2026-145364** HIGH 8.2 · Istio: Ambient mode mTLS bypass via PeerAuthentication bug · 영향: istio/istio: >= 1.31.0, < 1.31.4, >= 1.30.0, < 1.30.8
- **CVE-2026-145366** HIGH 8.2 · Istio: Workload identity impersonation via a mis-encoded SAN when using an external certificate signer · 영향: istio/istio: >= 1.30.0, < 1.30.9, >= 1.31.0, < 1.31.5, >= 1.32.0, < 1.32.1
- **CVE-2026-145367** HIGH 7.7 · Istio: ztunnel does not enforce AuthorizationPolicy trust domain restrictions · 영향: istio/istio: >= 1.30.0, < 1.30.9, >= 1.31.0, < 1.31.5, >= 1.32.0, < 1.32.1
- **CVE-2026-145368** HIGH 7.7 · Istio: istiod crash (DoS) on an xDS NACK for an unsubscribed resource type · 영향: istio/istio: >= 1.30.0, < 1.30.9, >= 1.31.0, < 1.31.5, >= 1.32.0, < 1.32.1
- **CVE-2026-145369** MEDIUM 6.4 · Istio Gateway can bypass strict gateway merging via internal annotations · 영향: istio/istio: >= 1.30.0, < 1.30.9, >= 1.31.0, < 1.31.5, >= 1.32.0, < 1.32.1
- **CVE-2026-145370** HIGH 7.7 · Istio: Control-plane DoS via unbounded JWKS fetch in `RequestAuthentication` · 영향: istio/istio: >= 1.30.0, < 1.30.9, >= 1.31.0, < 1.31.5, >= 1.32.0, < 1.32.1
- **CVE-2026-145371** HIGH 7.7 · Istio: istiod crash (DoS) via an endpointless DNS ServiceEntry attached to a waypoint · 영향: istio/istio: >= 1.30.0, < 1.30.9, >= 1.31.0, < 1.31.5, >= 1.32.0, < 1.32.1
- **CVE-2026-145372** HIGH 7.7 · istiod crash-loop (DoS) via the gateway-name pod label when Gateway API is disabled · 영향: istio/istio: >= 1.30.0, < 1.30.9, >= 1.31.0, < 1.31.5, >= 1.32.0, < 1.32.1
- **CVE-2026-147483** MEDIUM 6.9 · http.client accepts responses with conflicting Content-Lengths, enabling response splitting · 영향: Python Software Foundation/CPython: <3.16.0
- **CVE-2026-58250** HIGH 7.5 · NATS Server: Pre-auth server crash via double INFO in leafnode handshake · 영향: nats-io/nats-server: < 2.11.17, >= 2.12.0-preview.1, < 2.12.8
- **CVE-2026-64858** MEDIUM 5.3 · vulnerability-operator: IDOR exposing vulnerability reports via unauthenticated Report Handler · 영향: ckotzbauer/vulnerability-operator: < 0.28.16
- **CVE-2026-65840** CRITICAL 9.6 · Fider: Cross-Tenant Authentication Bypass via Missing tenant_id Filter in getVerificationByKey · 영향: getfider/fider: < 0.36.0
- **CVE-2026-68548** CRITICAL 9.4 · Algernon: Case-insensitive filesystem lets unauthenticated requests bypass /admin,/repo,/data permission-prefix gate · 영향: xyproto/algernon: < 1.17.10
- **CVE-2026-81193** HIGH 7.5 · phonenumbers: Remote panic in Parse() via crafted RFC3966 input with `tel:` after `;phone-context=` · 영향: nyaruka/phonenumbers: < 1.8.1, >= 2.0.0, < 2.0.4
- **CVE-2026-81492** MEDIUM 5.9 · phonenumbers: Unbounded allocation in Format()/IsValidNumber() via untrusted PhoneNumber.NumberOfLeadingZeros · 영향: nyaruka/phonenumbers: < 1.8.1, >= 2.0.0, < 2.0.4
- **CVE-2026-92542** MEDIUM 6.9 · Blind VXLAN injection into encrypted overlay networks from cluster peer · 영향: Docker/Docker Engine: <25.0.19, 26.0.0 ~ <29.8.2; Docker/Docker Engine overlay network driver: <v25.0.19, v26.0.0 ~ <*; Moby/Moby overlay network driver: v2.0.0-beta.0 ~ <v2.0.0-beta.25
- **CVE-2026-97044** 점수 없음  · Excessive CPU consumption in IDNA processing in net/http · 영향: Go standard library/net/http: <1.26.12; Go standard library/net/http/internal/httpcommon: <1.26.12; Go standard library/net/http: 1.27.0-0 ~ <1.27.5; Go standard library/net/http/internal/http2: 1.27.0-0 ~ <1.27.5; Go standard library/net/http/internal/httpcommon: 1.27.0-0 ~ <1.27.5; golang.org/x/net/golang.org/x/net/idna: <0.64.0
- **CVE-2026-97047** 점수 없음  · Excessive CPU usage in ReverseProxy when forwarding many trailers in net/http/httputil · 영향: Go standard library/net/http: <1.26.12; Go standard library/net/http/httputil: <1.26.12; Go standard library/net/http/httputil: 1.27.0-0 ~ <1.27.5; Go standard library/net/http/internal/http2: 1.27.0-0 ~ <1.27.5; golang.org/x/net/golang.org/x/net/http2: <0.64.0
- **CVE-2026-97048** 점수 없음  · Excessive allocations in media type parsing in net/http, net/http/httputil, and mime/multipart · 영향: Go standard library/mime/multipart: <1.26.12, 1.27.0-0 ~ <1.27.5; Go standard library/net/http: <1.26.12, 1.27.0-0 ~ <1.27.5; Go standard library/net/http/httputil: <1.26.12, 1.27.0-0 ~ <1.27.5
- **CVE-2026-97049** 점수 없음  · Small field names can pin large Content-Disposition headers in memory in mime/multipart · 영향: Go standard library/mime/multipart: <1.26.12, 1.27.0-0 ~ <1.27.5
- **CVE-2026-97050** 점수 없음  · Excessive memory consumption from unused JSON errors in decoding in encoding/json · 영향: Go standard library/encoding/json: 1.27.0-0 ~ <1.27.5; Go standard library/encoding/json/v2: 1.25.0-0 ~ <1.27.5
- **CVE-2026-97053** 점수 없음  · HTTPS proxy HTTP/2 connection pooled under target authority in net/http · 영향: Go standard library/net/http: <1.26.12, 1.27.0-0 ~ <1.27.5

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express 블로그 피드, Express Security Updates, Ruby 뉴스 피드, Rails Security Announcements, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.10 · 전체 1825건 · 최근 7일 신규 11건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-10 | CVE-2026-136858 | JetBrains / TeamCity | - | Unknown | 2026-12-13 |
| 2026-12-10 | CVE-2026-147577 | Fortinet / FortiAnalyzer and FortiManager | - | Unknown | 2026-12-13 |
| 2026-12-10 | CVE-2026-0342 | Palo Alto Networks / PAN-OS | - | Unknown | 2026-12-24 |
| 2026-12-10 | CVE-2026-105519 | Microsoft / Windows | - | Unknown | 2026-12-13 |
| 2026-12-09 | CVE-2026-23871 | Meta Platforms / WhatsApp | - | Unknown | 2026-12-23 |
| 2026-12-09 | CVE-2026-52910 | Linux / Kernel | Linux kernel | Unknown | 2026-12-12 |
| 2026-12-09 | CVE-2026-142748 | Microsoft / .NET Framework | - | Known | 2026-12-12 |
| 2026-12-09 | CVE-2026-145717 | F5 / BIG-IP APM | - | Unknown | 2026-12-12 |
| 2026-12-09 | CVE-2026-144435 | F5 / AI Guardrails and Red Team | - | Unknown | 2026-12-23 |
| 2026-12-09 | CVE-2026-131530 | Cisco / Secure Email Gateway | - | Unknown | 2026-12-12 |
| 2026-12-07 | CVE-2026-145693 | Microsoft / Exchange Server | - | Unknown | 2026-12-10 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-10T20:41:23.144Z ~ 2026-12-11T20:44:48.511Z · 새 CVE 403건 · 감시 제품 해당 2건 · 기준 통과 1건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

### 인벤토리 제품

- **CVE-2026-123885** [Spring] CVSS 7.8 (인벤토리 제품) · live information startup mode is vulnerable for remote code execution
  - 영향 범위(공식 레코드): Spring/Spring Tools for Eclipse: <=5.4.1; Spring/Spring Tools for VSCode / Cursor / Theia: <=2.4.1 · https://www.cve.org/CVERecord?id=CVE-2026-123885

기준 미달(보고 안 함) 제품별 건수: sudo 1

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

**새로 생김 (기준 2026-12-11 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 1개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- minimatch 11.0.9 → 11.0.10 · 최고 CVSS 3.7 · 권고 1건 · CVE-2026-141514

