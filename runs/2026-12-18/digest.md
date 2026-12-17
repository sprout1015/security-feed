# 보안 수집 요약 — 2026-12-18

수집 시각: 2026-12-18T05:31+09:00 (KST)

이 파일은 수집기가 만든 사실 목록이다. 레벨 판정과 해석은 루틴이 원문을 읽고 한다.
KEV 대조는 kev_lookup.json(오늘 자료에 나온 CVE만)을 쓴다. kev_index.json·library_matches.json 은 크므로 통째로 읽지 않는다.

## 0. 오늘의 변화

- 바뀐 공식 소스 11개 · 새 KEV 3건 (CVE-2026-151754, CVE-2026-154269, CVE-2026-145705) · 레이더 대상 CVE 6건 · 라이브러리 새 항목 0건 · 해결 0건
- 조용한 날: 아니오
- 담당 모델: Opus — 레이더 기준 통과 CVE: CVE-2026-143945, CVE-2026-151070 (기반 구성요소 EPSS 미확인), CVE-2026-128988 (기반 구성요소 EPSS 미확인), CVE-2026-150630 (기반 구성요소 EPSS 미확인), CVE-2026-150691 (기반 구성요소 EPSS 미확인) 외 1; nodejs-vuln-rss: 식별자 없는 새 줄 9개(새 공지인지 판단 필요); nodejs-vuln-blog: 식별자 없는 새 줄 2개(새 공지인지 판단 필요); nextjs-ghsa: 새 식별자 CVE-2026-154798, CVE-2026-154799, CVE-2026-154800, CVE-2026-154801
- Opus로 보내지 않은 근거: spring-security: 새 식별자 없음(순서·재등장만)

## 1. 공식 소스 원문
전체 32 · 수집 성공 32 · 바뀜 11 · 실패 0

### 바뀐 소스 (루틴은 이 소스들의 diff와 원문을 읽는다)

#### Node.js 보안 릴리스 RSS (`nodejs-vuln-rss`) — 대상: Node.js
- 원문: https://nodejs.org/en/feed/vulnerability.xml
- 추가 9줄 / 삭제 1줄 · diff: `runs/2026-12-18/diffs/nodejs-vuln-rss.diff` · 전체 텍스트: `state/latest/nodejs-vuln-rss.txt`

```text
<lastBuildDate>Thu, 17 Dec 2026 20:26:56 GMT</lastBuildDate>
<![CDATA[Node.js 26.15.1 fixes a critical vulnerability in JSON.parse]]>
</title>
<link>https://nodejs.org/en/blog/vulnerability/december-2026-json-parse-vulnerability</link>
<guid isPermaLink="false">/blog/vulnerability/december-2026-json-parse-vulnerability?1797465600000</guid>
<pubDate>Thu, 17 Dec 2026 00:00:00 GMT</pubDate>
</item>
<item>
<title>
```

#### Node.js 보안 릴리스 블로그 (`nodejs-vuln-blog`) — 대상: Node.js
- 원문: https://nodejs.org/en/blog/vulnerability
- 추가 2줄 / 삭제 2줄 · diff: `runs/2026-12-18/diffs/nodejs-vuln-blog.diff` · 전체 텍스트: `state/latest/nodejs-vuln-blog.txt`

```text
Node.js 26.15.1 fixes a critical vulnerability in JSON.parse
VulnerabilitiesNode.js 26.15.1 fixes a critical vulnerability in JSON.parse
```

#### PHP 연도별 공지 (`php-archive`) — 대상: PHP
- 원문: https://www.php.net/archive/{year}.php
- 추가 14줄 / 삭제 1줄 · diff: `runs/2026-12-18/diffs/php-archive.diff` · 전체 텍스트: `state/latest/php-archive.txt`

```text
PHP 8.2.37, PHP 8.3.38, PHP 8.4.29, PHP 8.5.14, and PHP 8.6.1 Released!
17 Dec 2026
SecurityPHP 8.2.37, PHP 8.3.38, PHP 8.4.29, PHP 8.5.14, and PHP 8.6.1 Released!
The PHP development team announces the immediate availability of PHP 8.2.37, PHP 8.3.38, PHP 8.4.29, PHP 8.5.14, and PHP 8.6.1.
These are security releases.
All PHP 8.2, PHP 8.3, PHP 8.4, PHP 8.5, and PHP 8.6 users are encouraged to upgrade to these version.
For source downloads of the new versions please visit our downloads page,
Windows source and binaries can also be found there.
The lists of changes are recorded in the changelogs for each release:
8.2.37,
8.3.38,
8.4.29,
8.5.14, and
8.6.1.
```

#### PHP ChangeLog 8 (`php-changelog-8`) — 대상: PHP 8.x
- 원문: https://www.php.net/ChangeLog-8.php
- 추가 663줄 / 삭제 1줄 · diff: `runs/2026-12-18/diffs/php-changelog-8.diff` · 전체 텍스트: `state/latest/php-changelog-8.txt`
- 오늘 처음 본 식별자: CVE-2024-8928, CVE-2026-128988, CVE-2026-150185, CVE-2026-150387, CVE-2026-150630, CVE-2026-150690, CVE-2026-150691, CVE-2026-150728, CVE-2026-150739, CVE-2026-151055, CVE-2026-151056, CVE-2026-151070, CVE-2026-151083, CVE-2026-151112, CVE-2026-151113, GHSA-2cjx-4p9f-p5vq, GHSA-2j6r-mvv5-p6pf, GHSA-2pc2-jj6q-5rph, GHSA-588p-2r25-9crr, GHSA-626f-5vcj-8h2p, GHSA-6mvj-rw88-vq2q, GHSA-72xx-jh52-448m, GHSA-846w-7xwm-8x7c, GHSA-8mvj-9vcm-2r68, GHSA-8w5p-3fr7-83xp, GHSA-jh9v-8282-q3w8, GHSA-m3cg-vcm6-v2vc, GHSA-m3cq-rxj5-32q9, GHSA-q3c8-9r63-7m6r, GHSA-q8fm-p8fx-h6r6

```text
PHP 8.2.37, PHP 8.3.38, PHP 8.4.29, PHP 8.5.14, and PHP 8.6.1 Released!
Version 8.6.1
17 Dec 2026
Apache:
Fixed <https://github.com/php/php-src/security/advisories/GHSA-6mvj-rw88-vq2q> GHSA-6mvj-rw88-vq2q (PHP Apache module use-after-free during internal redirects). (CVE-2026-151113)
Fixed <https://github.com/php/php-src/security/advisories/GHSA-q3c8-9r63-7m6r> GHSA-q3c8-9r63-7m6r (PHP Apache module memory corruption after an included script is aborted). (CVE-2026-150630)
Core:
Fixed <https://github.com/php/php-src/security/advisories/GHSA-626f-5vcj-8h2p> GHSA-626f-5vcj-8h2p (Temporary files left behind by aborted requests can fill the disk). (CVE-2024-8928)
Fixed zend_mm_alloc_pages() not retrying the allocation after zend_mm_gc() freed pages.
Fixed AST printing of interface extends list as implements.
Fixed AST printing dropping fully qualified and namespace-relative prefixes of class names in implements, catch, and trait use lists.
Fixed AST export dropping the braces of dynamic class constant fetches.
Fixed bug GH-25238 (ReflectionProperty::isInitialized() skips lazy init once cached).
Fixed bug GH-25265 (Misaligned read for virtual internal props in hooked subclass).
Fixed bug GH-25314 (Assertion in ZEND_DO_FCALL: reference returned by &__get() reaches property hook TMP result).
Fix support for never-returning functions in PFAs.
Fixed bug GH-25302 (Use-after-free in zend_compile_const_decl() with OPcache during concurrent compilation).
Fixed use-after-free when the error handler releases a string while an "Illegal string offset" warning is raised for its offset in a read, ?? or nested isset()/empty().
Fixed partial function applications in eval'd or included code, or in class constants, reusing a stale cached function with wrong bound arguments.
Fixed anonymous class names being truncated at the NUL byte in error messages, the error log, and HTML and XML-RPC error output.
Fixed AST printing dropping readonly on promoted constructor parameters.
Fixed bug GH-25311 (Assertion ret == SUCCESS in array_map()/array_filter() after delayed out-of-memory).
Fixed AST export of by-reference property hooks.
Fixed AST export of property hook parameter lists and attributes.
Fixed object_properties_load() adding integer keys to property tables, which made the properties unreadable and clone hit an assertion.
```

#### PHP php-src 보안 권고 (`php-src-ghsa`) — 대상: PHP
- 원문: https://github.com/php/php-src/security/advisories
- 추가 986줄 / 삭제 831줄 · diff: `runs/2026-12-18/diffs/php-src-ghsa.diff` · 전체 텍스트: `state/latest/php-src-ghsa.txt`
- 오늘 처음 본 식별자: CVE-2008-2051, CVE-2024-8928, CVE-2026-128988, CVE-2026-150185, CVE-2026-150387, CVE-2026-150630, CVE-2026-150690, CVE-2026-150691, CVE-2026-150728, CVE-2026-150739, CVE-2026-151055, CVE-2026-151056, CVE-2026-151070, CVE-2026-151083, CVE-2026-151112, CVE-2026-151113, GHSA-2cjx-4p9f-p5vq, GHSA-2j6r-mvv5-p6pf, GHSA-2pc2-jj6q-5rph, GHSA-588p-2r25-9crr, GHSA-626f-5vcj-8h2p, GHSA-6mvj-rw88-vq2q, GHSA-72xx-jh52-448m, GHSA-846w-7xwm-8x7c, GHSA-8mvj-9vcm-2r68, GHSA-8w5p-3fr7-83xp, GHSA-jh9v-8282-q3w8, GHSA-m3cg-vcm6-v2vc, GHSA-m3cq-rxj5-32q9, GHSA-q3c8-9r63-7m6r

```text
{
"cve_id": "CVE-2024-8928",
"cvss": {
"score": null,
"vector_string": null
},
"cwe_ids": [
"CWE-400",
"CWE-459"
],
"description": "### Summary\n\nCertain abnormal request-termination paths leave PHP temporary files on disk. In the CGI, FPM and LiteSpeed SAPIs, an unauthenticated remote attacker can make request startup fail after PHP has stored uploaded files or buffered a request body. Repeating the request can exhaust disk space or available inodes.\n\nAn unauthenticated remote trigger for the hard memory limit is a denial-of-service security issue in its own right because it terminates the PHP process. This advisory covers the additional problem that temporary files survive that termination and can accumulate across replacement workers. A remotely triggerable hard timeout can have the same additional effect.\n\n### Details\n\nPHP writes multipart uploads to temporary files before the application script starts. It uses `upload_tmp_dir`, with a fallback to the system temporary directory. PHP also buffers non-multipart request bodies in a temporary stream, which spills to disk when it reaches 16 KiB. These files are normally removed during request shutdown.\n\nThe CGI, FPM and LiteSpeed SAPIs skip normal request shutdown when startup fails. CGI and FPM also exit the affected worker. Files already written by the request are therefore left behind.\n\nThe reported trigger is a multipart request containing one or more file parts followed by a field with a very long name or value. Parsing the later field can exceed `memory_limit` after the uploads have been written. The report reproduced this with a 35 MB field name, `post_max_size=48M` and `memory_limit=128M`.\n\nIn FPM, startup can also fail if the FastCGI connection closes while PHP writes a startup warning to it, such as a warning about an excessively nested input variable. This does not require memory exhaustion. Exploitation through an HTTP frontend requires the frontend to close the FastCGI connection and PHP to attempt the warning write.\n\nThe fix additionally handles temporary files left by PHP's hard process-exit paths. On non-thread-safe Unix-like builds, the hard timeout terminates a process that has not finished handling its execution timeout. The hard memory limit terminates the process when an ordinary allocation would exceed the limit controlled by `memory_hard_limit_percent`. On thread-safe builds, this ends every thread. Uploaded files, buffered request bodies, and files backing `tmpfile()` or `php://temp` streams can all be left behind.\n\nThe fix removes uploaded files and the buffered request body when startup fails. Before a hard timeout or hard memory limit terminates the process, PHP also removes temporary files already registered for cleanup, including those belonging to other threads. Files already moved with `move_uploaded_file()` are retained. This cleanup is best effort. A file created concurrently with process termination can remain before its path has been registered, but it has not yet received the upload or buffered request data.\n\n### Impact\n\nThe startup vulnerability can be triggered before application code runs and does not require application credentials. The attacker needs a reachable URL handled by PHP and a request that causes startup to fail. Uploading files requires `file_uploads` to be enabled, which is the default. The memory-exhaustion trigger depends on the accepted request-body size and the memory available during parsing. The demonstrated request body was about a quarter of the configured memory limit.\n\nIn the demonstrated startup attack, the attacker supplies the data that remains on disk. PHP does not remove those files when the worker is replaced, so repeated requests can exhaust disk space or inodes and prevent PHP or other software from writing to the affected filesystem. Repeated CGI or FPM worker termination can also reduce service availability.\n\nThe hard-exit paths are security-relevant when an unauthenticated remote attacker can trigger them while temporary files exist. A remote trigger for the hard memory limit already causes process-level denial of service, particularly on thread-safe deployments where other active requests are terminated. The file leak adds persistent resource exhaustion and may affect temporary files from those other requests. Such triggers depend on the application or configuration. Examples include an input-dependent large native allocation, prolonged native processing, or a reduced `memory_hard_limit_percent` that allows request parsing itself to reach the hard limit. Temporary-file leaks caused only by trusted application code are additional cleanup bugs addressed by the same fix.\n\n### Affected versions\n\nCode inspection shows the startup cleanup problem was already present in PHP 4.0.6. The exact first affected release has not been established. The hard timeout was added in PHP 7.1.0. The current hard memory limit mechanism was added in PHP 8.2.35, 8.3.36, 8.4.27 and 8.5.12.\n\n### Mitigation\n\nUpgrade to the fixed release for your PHP branch when it becomes available. Until then, keeping `post_max_size` and the web server's request-body limit well below `memory_limit` reduces exposure to the reported memory-exhaustion trigger. Disable `file_uploads` where uploads are not needed. These measures do not eliminate every startup-abort or hard-exit path.\n\nUse dedicated temporary storage for `upload_tmp_dir` and, where appropriate, `sys_temp_dir` to limit the effect on other services. Periodically remove abandoned PHP temporary files using an age and ownership policy that avoids files belonging to active requests.\n\nPHP cannot guarantee cleanup after an external process kill or crash, so periodic cleanup remains useful after the upgrade.",
"ghsa_id": "GHSA-626f-5vcj-8h2p",
"html_url": "https://github.com/php/php-src/security/advisories/GHSA-626f-5vcj-8h2p",
"published_at": "2026-12-17T14:14:08Z",
"severity": "high",
"summary": "Temporary files left behind by aborted requests can fill the disk",
"updated_at": "2026-12-17T14:14:08Z",
"vulnerabilities": [
{
"package": {
"ecosystem": "other",
"name": "engine"
},
"patched_versions": "8.2.37",
"vulnerable_functions": [],
```

#### Spring Security Advisories (`spring-security`) — 대상: Spring Framework, Spring Boot
- 원문: https://spring.io/security/
- 추가 7줄 / 삭제 7줄 · diff: `runs/2026-12-18/diffs/spring-security.diff` · 전체 텍스트: `state/latest/spring-security.txt`

```text
| LOW | </security/cve-2026-41698> CVE-2026-41698 | Spring Vault | November 19, 2026 | 7 versions
| LOW | </security/cve-2026-59329> CVE-2026-59329 | Spring Security | November 19, 2026 | 8 versions
| HIGH | </security/cve-2026-59330> CVE-2026-59330 | Spring Security | November 19, 2026 | 4 versions
| HIGH | </security/cve-2026-59338> CVE-2026-59338 | Spring AI | November 19, 2026 | 4 versions
| MEDIUM | </security/cve-2026-59342> CVE-2026-59342 | Spring Data MongoDB | November 19, 2026 | 7 versions
| MEDIUM | </security/cve-2026-59352> CVE-2026-59352 | Spring Web Services | November 19, 2026 | 5 versions
| MEDIUM | </security/cve-2026-59362> CVE-2026-59362 | Spring Integration | November 19, 2026 | 6 versions
```

#### Next.js 보안 권고 (`nextjs-ghsa`) — 대상: Next.js
- 원문: https://github.com/vercel/next.js/security/advisories
- 추가 8줄 / 삭제 8줄 · diff: `runs/2026-12-18/diffs/nextjs-ghsa.diff` · 전체 텍스트: `state/latest/nextjs-ghsa.txt`
- 오늘 처음 본 식별자: CVE-2026-154798, CVE-2026-154799, CVE-2026-154800, CVE-2026-154801

```text
"cve_id": "CVE-2026-154799",
"updated_at": "2026-12-17T01:45:54Z",
"cve_id": "CVE-2026-154800",
"updated_at": "2026-12-17T01:46:54Z",
"cve_id": "CVE-2026-154801",
"updated_at": "2026-12-17T01:47:50Z",
"cve_id": "CVE-2026-154798",
"updated_at": "2026-12-17T01:44:24Z",
```

#### Go Vulnerability Database (`go-vulndb`) — 대상: Go
- 원문: https://vuln.go.dev/index/vulns.json
- 추가 310줄 / 삭제 11줄 · diff: `runs/2026-12-18/diffs/go-vulndb.diff` · 전체 텍스트: `state/latest/go-vulndb.txt`
- 오늘 처음 본 식별자: CVE-2026-102644, CVE-2026-104088, CVE-2026-104193, CVE-2026-110796, CVE-2026-110800, CVE-2026-110801, CVE-2026-115581, CVE-2026-115582, CVE-2026-115583, CVE-2026-115761, CVE-2026-63480, CVE-2026-63631, CVE-2026-64673, CVE-2026-64853, CVE-2026-64854, CVE-2026-73859, CVE-2026-77527, CVE-2026-77562, CVE-2026-77563, CVE-2026-77566, CVE-2026-77623, CVE-2026-77624, CVE-2026-82401, CVE-2026-84362, CVE-2026-85280, CVE-2026-87003, GHSA-2grc-qr7q-6m36, GHSA-2r59-v6hw-47v8, GHSA-45f2-5q3r-xgg6, GHSA-479r-gv45-rqj9, GHSA-4j3m-92w4-89g3, GHSA-55vq-g34m-xp8f, GHSA-55x7-cxhh-m8j3, GHSA-5784-6qcr-48fq, GHSA-5q99-9mgg-pcwh, GHSA-6jjj-57g2-ph6c, GHSA-6vhf-4wcm-2r83, GHSA-6wwm-chj6-h3p2, GHSA-738m-7888-jfv8, GHSA-7g9f-57qp-jhgx, GHSA-8w7m-q6hg-mfqm, GHSA-93hm-8q29-c8cr, GHSA-96f3-j94p-x9jv, GHSA-f72x-6fm6-94rq, GHSA-fcj2-hj27-hj26, GHSA-g6qh-g3pq-5cpm, GHSA-gxhm-8569-26mq, GHSA-h9jm-vfr6-ppcp, GHSA-hcvx-6gpv-2x44, GHSA-hwp8-w8pv-xq8f, GHSA-mgh6-c957-m897, GHSA-mxrh-2rxr-6mqc, GHSA-pr5r-qq8m-ppjq, GHSA-q522-4f3c-h4g8, GHSA-qchr-fph4-5x9f, GHSA-qcwp-vgvh-h3cm, GHSA-r7g8-78wq-m666, GHSA-rh46-vc3j-w2w3, GHSA-rxjw-584q-hxjr, GHSA-v9r2-48m8-49fm, GHSA-v9vv-w45w-rppw, GHSA-w3c3-gp3p-3wxm, GHSA-xgxf-49p8-rqqp, GHSA-xp5w-5hxg-r7wq, GHSA-xx8h-gw9m-m95p, GO-2026-7097, GO-2026-7100, GO-2026-7101, GO-2026-7102, GO-2026-7103, GO-2026-7104, GO-2026-7105, GO-2026-7106, GO-2026-7107, GO-2026-7108, GO-2026-7109, GO-2026-7111, GO-2026-7112, GO-2026-7113, GO-2026-7114, GO-2026-7115, GO-2026-7118, GO-2026-7119, GO-2026-7120, GO-2026-7121, GO-2026-7122, GO-2026-7123, GO-2026-7124, GO-2026-7125, GO-2026-7126, GO-2026-7127, GO-2026-7128, GO-2026-7129, GO-2026-7130, GO-2026-7135, GO-2026-7136, GO-2026-7137, GO-2026-7138, GO-2026-7139, GO-2026-7143, GO-2026-7144, GO-2026-7145, GO-2026-7150, GO-2026-7153

```text
"modified": "2026-12-16T21:40:52Z"
"modified": "2026-12-16T21:36:23Z"
"modified": "2026-12-16T21:40:52Z"
"modified": "2026-12-16T21:40:52Z"
"modified": "2026-12-16T21:40:52Z"
"aliases": [
"GHSA-8r27-mm5g-38ww"
],
"modified": "2026-12-16T21:35:59Z"
"modified": "2026-12-16T21:35:59Z"
"modified": "2026-12-16T21:36:13Z"
"CVE-2026-104088",
"GHSA-rh46-vc3j-w2w3"
],
"id": "GO-2026-7097",
"modified": "2026-12-16T21:59:06Z"
},
{
"aliases": [
},
{
"aliases": [
"CVE-2026-64853",
"GHSA-4j3m-92w4-89g3"
],
```

#### .NET Announcements (`dotnet-announcements`) — 대상: .NET, ASP.NET Core
- 원문: https://github.com/dotnet/announcements/issues?q=is%3Aissue+label%3ASecurity
- 추가 1줄 / 삭제 1줄 · diff: `runs/2026-12-18/diffs/dotnet-announcements.diff` · 전체 텍스트: `state/latest/dotnet-announcements.txt`

```text
ProTip! What’s not been updated in a month: updated:<2026-11-17.
```

#### RustSec Advisory Database (`rustsec-feed`) — 대상: Rust 크레이트
- 원문: https://rustsec.org/feed.xml
- 추가 631줄 / 삭제 291줄 · diff: `runs/2026-12-18/diffs/rustsec-feed.diff` · 전체 텍스트: `state/latest/rustsec-feed.txt`
- 오늘 처음 본 식별자: RUSTSEC-2025-0164, RUSTSEC-2026-0683, RUSTSEC-2026-0684, RUSTSEC-2026-0685, RUSTSEC-2026-0686, RUSTSEC-2026-0687, RUSTSEC-2026-0688, RUSTSEC-2026-0689, RUSTSEC-2026-0690

```text
<updated>2026-12-17T12:00:00+00:00</updated>
<entry>
<title>RUSTSEC-2026-0688: numkeys-types contained malicious code</title>
<id>https://rustsec.org/advisories/RUSTSEC-2026-0688.html</id>
<updated>2026-12-17T12:00:00+00:00</updated>
<category term="malicious"/>
<link href="https://rustsec.org/advisories/RUSTSEC-2026-0688.html" rel="alternate" type="text/html" title="RUSTSEC-2026-0688: numkeys-types contained malicious code"/>
<published>2026-12-17T12:00:00+00:00</published>
<summary xml:lang="en">`numkeys-types` was removed from crates.io for malicious code</summary>
<content xml:lang="en" type="html">
<article>
<span class="floating-menu">
<a href="https://github.com/RustSec/advisory-db/commits/main/crates/numkeys-types/RUSTSEC-2026-0688.md">History</a> ⋅
<a href="https://github.com/RustSec/advisory-db/edit/main/crates/numkeys-types/RUSTSEC-2026-0688.md">Edit</a> ⋅
<a href="https://api.osv.dev/v1/vulns/RUSTSEC-2026-0688">JSON (OSV)</a>
</span>
<header>
<h1>
RUSTSEC-2026-0688
</h1>
<span class="subtitle">
<p>
<code>numkeys-types</code> was removed from crates.io for malicious code</p>
</span>
</header>
```

#### Kubernetes Official CVE Feed (`k8s-cve-feed`) — 대상: Kubernetes
- 원문: https://kubernetes.io/docs/reference/issues-security/official-cve-feed/index.json
- 추가 14줄 / 삭제 1줄 · diff: `runs/2026-12-18/diffs/k8s-cve-feed.diff` · 전체 텍스트: `state/latest/k8s-cve-feed.txt`
- 오늘 처음 본 식별자: CVE-2026-153332, GHSA-mj42-55pj-7cvp

```text
"updated_at": "2026-12-17T14:57:33Z"
"google_group_url": "https://groups.google.com/g/kubernetes-announce/search?q=CVE-2026-153332",
"issue_number": 145015
},
"content_text": "A security issue was discovered in `@kubernetes/client-node` **2.0.2** where the legacy `gcp` and `azure` kubeconfig auth providers bypass the opt-in `ExecCredentialPluginPolicy` (`DenyAll` or `Allowlist`). Kubeconfigs are normally trusted executable input, and default configurations (`AllowAll`) are unaffected.\n\nThis issue has been rated **Medium** ([CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H](https://www.first.org/cvss/calculator/3.1#CVSS:3.1/AV:L/AC:H/PR:L/UI:R/S:U/C:H/I:H/A:H), 6.7), assuming a low-privileged user permitted to supply a local kubeconfig to an application using a restrictive policy, and assigned **CVE-2026-153332**.\n\n### Am I vulnerable?\n\nKubernetes clusters and control-plane components are not affected. You are affected only if an application uses `@kubernetes/client-node` **2.0.2**, enables `DenyAll` or `Allowlist`, and authenticates with untrusted kubeconfigs.\n\nCheck your version with: `npm ls @kubernetes/client-node`\n\n#### Affected Versions\n\n- `@kubernetes/client-node` **2.0.2**\n\n### How do I mitigate this vulnerability?\n\nUpgrade to `@kubernetes/client-node` **2.0.3** or later. Prior to upgrading, reject or strip any user where `user.authProvider?.name` is `gcp` or `azure` after loading or merging kubeconfigs (for example, via `KubeConfig.getUsers()`). `ExecCredentialPluginPolicy` only restricts local process execution and is not a sandbox.\n\n#### Fixed Versions\n\n- `@kubernetes/client-node` **2.0.3**\n\n**Fix impact:** **2.0.3** removes the deprecated `gcp` and `azure` auth providers (including static `access-token` support). Matching entries are now silently ignored instead of raising an error. Migrate those kubeconfigs to `exec` credential plugins (`gke-gcloud-auth-plugin` for GKE or `kubelogin` for AKS).\n\n### Detection\n\nInspect loaded kubeconfigs for `gcp` or `azure` `auth-provider` entries with unexpected `cmd-path` or `cmd-args` fields, and check process logs for unexpected child processes from your Node.js process. If you find evidence of exploitation, please contact security@kubernetes.io.\n\n#### Additional Details\n\n- GitHub Security Advisory: https://github.com/kubernetes-client/javascript/security/advisories/GHSA-mj42-55pj-7cvp\n- Release 2.0.3: https://github.com/kubernetes-client/javascript/releases/tag/2.0.3\n- Fix PRs: https://github.com/kubernetes-client/javascript/pull/3198 (main), https://github.com/kubernetes-client/javascript/pull/3199 (release-2.0)\n\n#### Acknowledgements\n\nThis vulnerability was reported by Zachariah Mithani (AploSec). The issue was fixed and coordinated by Brendan Burns and Colin Ihrig.\n\n<!-- labels -->\n/area security\n/kind bug\n/committee security-response\n/label official-cve-feed\n/sig api-machinery\n",
"date_published": "2026-12-16T21:38:38Z",
"external_url": "https://www.cve.org/cverecord?id=CVE-2026-153332",
"id": "CVE-2026-153332",
"status": "fixed",
"summary": "@kubernetes/client-node legacy gcp and azure auth providers bypass ExecCredentialPluginPolicy",
"url": "https://github.com/kubernetes/kubernetes/issues/145015"
},
{
"_kubernetes_io": {
```

### 오늘 처음 본 CVE — 공식 레코드 요약 (cve_details.json, 벤더·CVE 상세 페이지를 따로 열지 않는다)

- **CVE-2008-2051** 점수 없음  · The escapeshellcmd API function in PHP before 5.2.6 has unknown impact and conte · 영향: n/a/n/a: n/a
- **CVE-2024-8928** HIGH 8.7 · Temporary files left behind by aborted requests can fill the disk · 영향: PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1
- **CVE-2026-102644** MEDIUM 5.3 · Portainer: Authorization Bypass in Docker Dashboard Endpoint · 영향: portainer/portainer: >= 2.22.0, < 2.39.4, >= 2.40.0, < 2.44.0
- **CVE-2026-104088** CRITICAL 9.2 · OpenBao - Internal Operation Dispatching Leads to Token Creation · 영향: openbao/openbao: < 2.6.2
- **CVE-2026-104193** HIGH 7.7 · Terragrunt: CAS Git source `ref` values can execute local commands through `git fetch` · 영향: gruntwork-io/terragrunt: < 1.1.1
- **CVE-2026-110796** CRITICAL 9.3 · ZITADEL: Unauthenticated account takeover via passkey enrollment on Login V1 and Login V2 · 영향: zitadel/zitadel: >= 3.0.0, < 3.4.14, >= 4.0.0, < 4.16.2
- **CVE-2026-110800** LOW 2.3 · ZITADEL: Server-Side Request Forgery (SSRF) in Organization Domain HTTP Verification · 영향: zitadel/zitadel: < 4.16.2
- **CVE-2026-110801** CRITICAL 9.1 · ZITADEL: Unauthenticated Account Pre-Hijacking via Forged External Identity Provider Callback in Login V1 · 영향: zitadel/zitadel: >= 3.0.0, < 3.4.14, >= 4.0.0, < 4.16.2
- **CVE-2026-115581** HIGH 7.5 · imgproxy: custom BMP loader heap buffer overflow causes remote process crash · 영향: imgproxy/imgproxy: >= 4.0.0, < 4.0.12
- **CVE-2026-115582** HIGH 7.5 · imgproxy source-address guard permits CGNAT addresses · 영향: imgproxy/imgproxy: >= 3.15.0, <= 3.31.4, >= 4.0.0-beta.0, < 4.0.12
- **CVE-2026-115583** MEDIUM 4.7 · imgproxy: SVG sanitizer bypass: javascript: href on anchor elements survives sanitization · 영향: imgproxy/imgproxy: < 4.0.12
- **CVE-2026-115761** LOW 2.8 · Terragrunt: Provider-cache server /downloads route bypasses bearer-token auth and injects registry credentials into attacker-directed requests (confused deputy / SSRF) · 영향: gruntwork-io/terragrunt: < 1.1.2
- **CVE-2026-150185** HIGH 8.7 · Stale multibyte state in shell escaping can hang requests on ZTS builds · 영향: PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1
- **CVE-2026-150387** MEDIUM 5.3 · PHP-FPM sample status page XSS via status values inserted as HTML · 영향: PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1
- **CVE-2026-150690** MEDIUM 6.3 · OPcache shared cache type confusion can crash PHP workers · 영향: PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1
- **CVE-2026-150728** MEDIUM 6.3 · Session files handler leaks path existence in strict mode · 영향: PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1
- **CVE-2026-150739** HIGH 8.2 · Unbounded loop in DateTimeZone::getTransitions() can lead to denial of service · 영향: PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1
- **CVE-2026-151055** MEDIUM 6.9 · SOAP WSDL schema attribute that refers to itself can crash PHP · 영향: PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1
- **CVE-2026-151056** MEDIUM 6.9 · SOAP WSDL schema group references resolved without a depth limit can crash PHP · 영향: PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1
- **CVE-2026-151083** MEDIUM 6.9 · Mysqlnd over-reads in greeting and column definition packets · 영향: PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1
- **CVE-2026-151112** MEDIUM 6.9 · PDO Firebird BLOB fetch can return uninitialized memory · 영향: PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1
- **CVE-2026-153332** MEDIUM 6.7 · @kubernetes/client-node: legacy gcp and azure auth providers bypass ExecCredentialPluginPolicy · 영향: Kubernetes/kubernetes-client/javascript: 2.0.2 ~ <2.0.3
- CVE-2026-154798: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-154799: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-154800: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- CVE-2026-154801: 레코드 없음/조회 실패 (HTTP 404) — 원문 공지 내용으로만 판단
- **CVE-2026-63480** HIGH 8.8 · DevGuard: Path traversal in in-toto supply-chain link upload allows authenticated project members to write arbitrary files on the DevGuard server · 영향: l3montree-dev/devguard: < 1.8.0
- **CVE-2026-63631** CRITICAL 9.9 · Kubeflow Model Registry allows cross-tenant access through an overly broad Istio authorization policy · 영향: kubeflow/hub: < 0.3.11
- **CVE-2026-64673** MEDIUM 6.0 · Terragrunt: Engine ZIP archive extraction has no size or file-count limits, enabling decompression bomb DoS · 영향: gruntwork-io/terragrunt: < 1.1.1
- **CVE-2026-64853** HIGH 7.7 · Versity Gateway: CopyObject/UploadPartCopy object-key path traversal: a low-privileged user reads arbitrary files on the gateway host (POSIX/ScoutFS backend) · 영향: versity/versitygw: < 1.7.0
- **CVE-2026-64854** CRITICAL 9.8 · Versity Gateway: Pre-auth LDAP filter injection via access-key-id allows blind extraction of user secret keys · 영향: versity/versitygw: < 1.7.0
- **CVE-2026-73859** HIGH 7.5 · httpsign: Remote unauthenticated panic in VerifyRequest/VerifyResponse via crafted Signature-Input component parameters · 영향: yaronf/httpsign: < 0.5.2
- **CVE-2026-77527** MEDIUM 6.0 · DevGuard: Missing server-side validation of dependency-proxy "Minimum release age" allows silently disabling the cooldown supply-chain protection · 영향: l3montree-dev/devguard: < 1.9.1
- **CVE-2026-77562** MEDIUM 6.0 · DevGuard: Cross-tenant write to vulnerability events: missing object-level authorization on dependency-vuln event creation · 영향: l3montree-dev/devguard: < 1.8.0
- **CVE-2026-77563** MEDIUM 6.9 · DevGuard: Remote Code Execution via config files (checkov) · 영향: l3montree-dev/devguard: < 1.9.1
- **CVE-2026-77566** HIGH 7.7 · DevGuard: Cross-tenant webhook hijacking and deletion: missing organization-ownership check on webhook update/delete · 영향: l3montree-dev/devguard: < 1.9.1
- **CVE-2026-77623** MEDIUM 5.3 · Kargo: Missing Authorization Vulnerability in Generic Resource Creation API Endpoints · 영향: akuity/kargo: >= 0.1.0, < 1.9.10, >= 1.10.0, < 1.10.9, >= 1.11.0, < 1.11.12
- **CVE-2026-77624** CRITICAL 9.3 · Kargo: Privilege escalation via Generic Resource Creation API Endpoints · 영향: akuity/kargo: >= 0.1.0, < 1.9.10, >= 1.10.0, < 1.10.9, >= 1.11.0, < 1.11.12
- **CVE-2026-82401** CRITICAL 9.6 · Gogs: Arbitrary file write via git diff --output argument injection in DiffBinary · 영향: gogs/gogs: < 0.14.4-rc.1
- **CVE-2026-84362** MEDIUM 4.3 · Gogs repository API revision argument injection exposes internal details to logs · 영향: gogs/gogs: < 0.14.4
- **CVE-2026-85280** HIGH 8.2 · go-openapi swag: Uncontrolled resource consumption via YAML anchor/alias expansion in YAMLToJSON ("billion laughs") (DoS) · 영향: go-openapi/swag: < 0.27.1
- **CVE-2026-87003** MEDIUM 5.5 · Gortex: Symlink Following in Indexer File-Walk Allows Out-of-Repo Content Disclosure via search_text · 영향: zzet/gortex: < 0.63.0

### 형식만 바뀜 (시각·배너 등. 판단 불필요, 읽지 않는다)

Symfony Security Advisories (`symfony-advisories`), Django Security Archive (`django-security`)

### 변화 없음

Oracle Security Alerts, Oracle Security Alerts RSS, OpenJDK Vulnerability Advisories, Apache Tomcat 9 Security, Apache Tomcat 10 Security, Apache Tomcat 11 Security, Apache Log4j Security, Laravel 보안 권고 (Packagist), Laravel 보안 권고 (GitHub), Express 블로그 피드, Express Security Updates, Python security-announce, Ruby 뉴스 피드, Rails Security Announcements, nginx Security Advisories, Apache HTTP Server 2.4 Vulnerabilities, OpenSSL Vulnerabilities, PostgreSQL Security Information, Redis 보안 권고

## 2. CISA KEV (실제 악용 중)

카탈로그 2026.12.17 · 전체 1852건 · 최근 7일 신규 27건
모든 CVE의 KEV 여부는 `runs/D/kev_lookup.json`에서 조회한다(오늘 자료에 나온 CVE만 담김).

| 등재일 | CVE | 벤더 / 제품 | 감시 목록 | 랜섬웨어 | 조치 기한 |
|---|---|---|---|---|---|
| 2026-12-17 | CVE-2026-151754 | Barracuda Networks / Email Security Gateway (ESG) | - | Unknown | 2026-12-20 |
| 2026-12-17 | CVE-2026-154269 | Drupal / Core | - | Unknown | 2026-12-20 |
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
| 2026-12-11 | CVE-2026-140097 | Vite / Vite | - | Unknown | 2026-12-14 |

## 3. 새 CVE 레이더 (CVE.org 공식 목록)

대상 구간(UTC) 2026-12-16T20:44:09.134Z ~ 2026-12-17T20:24:03.567Z · 새 CVE 913건 · 감시 제품 해당 17건 · 기준 통과 6건 · EPSS 조회 ok
기준: 인벤토리 제품은 CVSS ≥ 7.0 또는 점수 미공개, 기반 구성요소는 CVSS ≥ 9.0, 공통으로 EPSS ≥ 0.5 또는 KEV 등재

### 인벤토리 제품

- **CVE-2026-143945** [Node.js] CVSS 9.8 · Node.js is vulnerable to remote code execution via memory corruption in JSON.parse() of malformed nested input
  - 영향 범위(공식 레코드): nodejs/node: 26.0.0 ~ <26.15.1 · https://www.cve.org/CVERecord?id=CVE-2026-143945

### 기반 구성요소

- **CVE-2026-151070** [PHP] CVSS 9.3 · MySQL string escaping bypass with the gb18030 charset can lead to SQL injection
  - 영향 범위(공식 레코드): PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1 · https://www.cve.org/CVERecord?id=CVE-2026-151070
- **CVE-2026-128988** [PHP] CVSS 9.2 · Shell escaping bypass with legacy charsets can lead to command injection
  - 영향 범위(공식 레코드): PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1 · https://www.cve.org/CVERecord?id=CVE-2026-128988
- **CVE-2026-150630** [PHP] CVSS 9.2 · PHP Apache module memory corruption after an included script is aborted
  - 영향 범위(공식 레코드): PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1 · https://www.cve.org/CVERecord?id=CVE-2026-150630
- **CVE-2026-150691** [PHP] CVSS 9.2 · JIT memory corruption after a process is terminated during a compilation
  - 영향 범위(공식 레코드): PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1 · https://www.cve.org/CVERecord?id=CVE-2026-150691
- **CVE-2026-151113** [PHP] CVSS 9.2 · PHP Apache module use-after-free during internal redirects
  - 영향 범위(공식 레코드): PHP Group/PHP: <8.2.37, 8.3.0 ~ <8.3.38, 8.4.0 ~ <8.4.29, 8.5.0 ~ <8.5.14, 8.6.0 ~ <8.6.1 · https://www.cve.org/CVERecord?id=CVE-2026-151113

기준 미달(보고 안 함) 제품별 건수: PHP 10, sudo 1

## 4. 라이브러리 대조 (lock 파일 × OSV)

실제 의존성 목록: `runs/D/dependency_index.json` (서비스별 패키지 이름→버전, 전이 의존성 포함). 공지 제품이 프레임워크의 하위 모듈(예: Spring Security, Spring LDAP, Twig)일 때 여기서 이름을 찾아 실제로 쓰는지 확인한다. 예: `jq -r '.services["alpha-match"] | keys[] | select(test("spring-security"))'`
서비스별 패키지 수: alpha-match 832개

감시 프로젝트 (공개 저장소에서 실행 때마다 가져옴):
- Alpha-Match (Alpha-Match/Alpha-Match@main): ok · 커밋 cbb1501 · lock 2개 · Gradle: Backend/Api-Server ✓, Backend/Batch-Server ✓
- endfield-attendance-android (sprout1015/endfield-attendance-android@main): disabled
- RAGDeck (sprout1015/RAGDeck@develop): disabled

lock 파일 4개 · 발견 3건

### 서비스: alpha-match (3건 · 패키지 1014개 · lock 4개)
전체: 패키지 3개에 권고 3건 · CVSS 7.0 이상 패키지 0개

**새로 생김 (기준 2026-12-17 대비, 0개)** — 루틴은 이것만 새로 판단한다
- 없음

**해결됨 (0개)**
- 없음

**기존 미조치 3개** (이미 보고됨, 상위 5개만 표시. 전체는 library_matches.json)
- semver 6.3.1 → 6.3.2 · 최고 CVSS 6.2 · 권고 1건 · CVE-2026-137201
- semver 7.7.3 → 7.8.6 · 최고 CVSS 6.2 · 권고 1건 · CVE-2026-137201
- minimatch 11.0.9 → 11.0.10 · 최고 CVSS 3.7 · 권고 1건 · CVE-2026-141514

