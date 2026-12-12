# 보안 수집 요약 — 2026-12-13

수집 시각: 2026-12-13T05:49+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 3개 · 새 KEV 1건 (CVE-2026-140097) · 레이더 대상 CVE 0건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Sonnet (Opus가 필요한 새 항목 없음)
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 3 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 6줄 / 삭제 6줄 · diff: `runs/2026-12-13/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| LOW | </security/cve-2026-41698> CVE-2026-41698 | Spring Vault | November 19, 2026 | 7 versions
| HIGH | </security/cve-2026-59330> CVE-2026-59330 | Spring Security | November 19, 2026 | 4 versions
| HIGH | </security/cve-2026-59331> CVE-2026-59331 | Spring Security | November 19, 2026 | 8 versions
| HIGH | </security/cve-2026-59338> CVE-2026-59338 | Spring AI | November 19, 2026 | 4 versions
| MEDIUM | </security/cve-2026-59349> CVE-2026-59349 | Spring Web Services | November 19, 2026 | 5 versions
| MEDIUM | </security/cve-2026-59353> CVE-2026-59353 | Spring Web Services | November 19, 2026 | 5 versions
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-13/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-12.
```

#### Kubernetes Official CVE Feed (`k8s-cve-feed`) — 대상: Kubernetes
- 원문: https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json
- 추가 2줄 / 삭제 2줄 · diff: `runs/2026-12-13/diffs/k8s-cve-feed.diff` · 전체 텍스트: `state/latest/k8s-cve-feed.txt`

```text
"updated_at": "2026-12-12T10:32:57Z"
"content_text": "A security issue was discovered in Kubernetes where an authenticated user who can create resources and control Services, Pods, or Nodes may be able to obtain the kube-controller-manager garbage collector's service account token. The garbage collector can get, list, watch, update, patch, and delete any resource in the cluster, including Secrets in every namespace.\n\nThis issue has been rated **High** ([CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H), 8.8), and assigned **CVE-2026-126533**.\n\nThe issue is triggered by a crafted owner reference on an object the user creates. Setting owner references requires no permission beyond creating the object. The garbage collector looks up the owner named in that reference, and a crafted name can redirect the lookup to the pods, services, or nodes proxy subresource.\n\n### Am I vulnerable?\n\nCommon configurations are affected, including clusters created with kubeadm, which runs kube-controller-manager with `--use-service-account-credentials=true` so each controller uses its own service account token. A cluster is affected if it runs an affected version of kube-controller-manager.\n\nA cluster is not affected in any of the following cases:\n\n- the garbage collector is disabled\n- kube-controller-manager runs with `--use-service-account-credentials=false` and authenticates to the API server with a client certificate\n- kube-controller-manager cannot open network connections to anything other than the API server, such as pods, nodes, or internet-addressable destinations an attacker controls.\n\nComponents other than kube-controller-manager that pass user-controlled names or namespaces to the `k8s.io/client-go` metadata client should also update client-go.\n\n#### Affected Versions\n\n- kube-controller-manager v1.37.0 - v1.37.3\n- kube-controller-manager v1.36.0 - v1.36.7\n- kube-controller-manager <= v1.35.11\n- k8s.io/client-go v0.37.0 - v0.37.3, v0.36.0 - v0.36.7, <= v0.35.11\n\nThe affected code has been present since at least v1.12.0 (in `k8s.io/client-go` since v0.16.0), so unsupported versions are also affected.\n\n### How do I mitigate this vulnerability?\n\nUpgrade kube-controller-manager to a fixed version.\n\nPrior to upgrading, this vulnerability can be mitigated by rejecting owner references whose name is not a valid object name, using the ValidatingAdmissionPolicy below. A real owner reference always holds an object's `metadata.name`, which can never contain `/` or `%` or be `.` or `..`, so the policy should not block legitimate writes. The policy matches every resource and fails closed, so deploy the binding with `validationActions: [\"Audit\", \"Warn\"]` first and switch to `[\"Deny\"]` once no legitimate writes trip it.\n\n```yaml\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n name: restrict-ownerreference-names\nspec:\n failurePolicy: Fail\n matchConstraints:\n resourceRules:\n - apiGroups: [\"*\"]\n apiVersions: [\"*\"]\n operations: [\"CREATE\", \"UPDATE\"]\n resources: [\"*/*\"] # 2026/12/10 update: an earlier version incorrectly had [\"*\"] \n validations:\n - expression: >-\n !has(object.metadata) || !has(object.metadata.ownerReferences) ||\n object.metadata.ownerReferences.all(o,\n !o.name.contains('/') && !o.name.contains('%') &&\n o.name != '.' && o.name != '..')\n message: \"ownerReferences[].name must be a valid object name (no '/', '%', '.', '..')\"\n---\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n name: restrict-ownerreference-names\nspec:\n policyName: restrict-ownerreference-names\n # Initially Audit/Warn, then switch to Deny\n validationActions: [\"Audit\", \"Warn\"]\n # validationActions: [\"Deny\"]\n```\n_2026/12/10 update: the initial VAP incorrectly had `resources: [\"*\"]`, which missed subresources and potential edits of owner references. Thanks to @pushkarj for reporting_\n\nPrior to upgrading, proxy requests by the garbage collector can also be denied directly with the ValidatingAdmissionPolicy below. The garbage collector does not use proxy subresources in normal operation, so the policy can be deployed in `Deny` mode. It matches the garbage collector's and kube-controller-manager's identities to prevent token forwarding regardless of whether kube-controller-manager runs with `--use-service-account-credentials=true` or not.\n\n```yaml\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicy\nmetadata:\n name: deny-garbage-collector-proxy\nspec:\n failurePolicy: Fail\n matchConstraints:\n resourceRules:\n - apiGroups: [\"\"]\n apiVersions: [\"v1\"]\n operations: [\"CONNECT\"]\n resources: [\"pods/proxy\", \"services/proxy\", \"nodes/proxy\"]\n matchConditions:\n - name: garbage-collector\n expression: >-\n request.userInfo.username == 'system:serviceaccount:kube-system:generic-garbage-collector' ||\n request.userInfo.username == 'system:kube-controller-manager'\n validations:\n - expression: \"false\"\n message: \"the garbage collector does not use proxy subresources\"\n---\napiVersion: admissionregistration.k8s.io/v1\nkind: ValidatingAdmissionPolicyBinding\nmetadata:\n name: deny-garbage-collector-proxy\nspec:\n policyName: deny-garbage-collector-proxy\n validationActions: [\"Deny\"]\n```\n\n#### Fixed Versions\n\n- kube-controller-manager master - fixed by #144791\n- kube-controller-manager v1.37.4 - fixed by #144793\n- kube-controller-manager v1.36.8 - fixed by #144794\n- kube-controller-manager v1.35.12 - fixed by #144795\n- k8s.io/client-go v0.37.4, v0.36.8, v0.35.12\n\n**Fix impact:** none. The client-go metadata client now rejects names and namespaces that are not valid path segments, matching the dynamic client; valid object names are unaffected.\n\nTo upgrade, refer to the documentation: https://kubernetes.io/docs/tasks/administer-cluster/cluster-upgrade/\n\n### Detection\n\nIn the API server audit log, look for:\n\n- `pods/proxy` requests (`objectRef.subresource` of `proxy`) made by `system:serviceaccount:kube-system:generic-garbage-collector`, which the garbage collector does not make in normal operation.\n- `nodes/proxy` requests (`objectRef.subresource` of `proxy`) made by `system:serviceaccount:kube-system:generic-garbage-collector`, which the garbage collector does not make in normal operation.\n- `services/proxy` requests (`objectRef.subresource` of `proxy`) made by `system:serviceaccount:kube-system:generic-garbage-collector`, which the garbage collector does not make in normal operation.\n- Requests authenticated as `system:serviceaccount:kube-system:generic-garbage-collector` whose `sourceIPs` are not the kube-controller-manager hosts.\n\nThese requests are typically recorded at the `Metadata` audit level. For a JSON-lines audit log, this command lists the proxy requests:\n\n```\njq -c 'select(.user.username==\"system:serviceaccount:kube-system:generic-garbage-collector\" and .objectRef.subresource==\"proxy\") | {ts: .requestReceivedTimestamp, resource: .objectRef.resource, ns: .objectRef.namespace, name: .objectRef.name}' audit.log\n```\n\nOwner reference names containing `/` or `%` never refer to a real object, so their presence is a strong signal of an exploitation attempt. Any object can carry an owner reference, so a complete search for them means listing every resource type in the cluster. Audit logs show owner references only for writes logged with request bodies (`Request` level or higher); common audit policies log custom resources at the `Metadata` level, so these writes are not fully auditable.\n\nA disclosed token expires within one hour by default. If exploitation is suspected, review activity by that identity in the hour after each proxy request above, especially update, patch, and delete requests, and get or list requests on sensitive objects such as Secrets.\n\nIf you find evidence that this vulnerability has been exploited, please contact security@kubernetes.io\n\n#### Acknowledgements\n\nThis vulnerability was identified by OpenAI. Thanks to Chris Ayoub for reporting.\n\nThe issue was released and coordinated by Jeremy Rickard and Marko Mudrinić.\n\nThank You,\n\nMicah Hausler on behalf of the Kubernetes Security Response Committee\n\n<!-- labels -->\n/area security\n/kind bug\n/committee security-response\n/label official-cve-feed\n/sig api-machinery\n",
```

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`), Symfony Security Advisories (`symfony-advisories`), Express 블로그 피드 (`express-feed`), Django Security Archive (`django-security`), Go Vulnerability Database (`go-vulndb`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Node.js 보안 릴리스 블로그, PHP 연도별 공지, PHP ChangeLog 8, PHP php-src 보안 권고, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Next.js 보안 권고, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, RustSec Advisory Database, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.11 · 전체 1826건 · 최근 7일 신규 12건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-11 | CVE-2026-140097 | Vite / Vite | - | Unknown | 2026-12-14 |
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

대상 구간(UTC) 2026-12-11T20:44:48.511Z ~ 2026-12-12T20:31:36.685Z · 새 CVE 254건 · 감시 제품 해당 1건 · 기준 통과 0건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

기준 미달(보고 안 함) 제품별 건수: glibc 1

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

**새로 생김 (기준 2026-12-12 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 1개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- minimatch 11.0.9 → 11.0.10 · 최고 CVSS 3.7 · 권고 1건 · CVE-2026-141514

