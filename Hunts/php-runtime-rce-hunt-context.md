# Hunt Context: PHP Runtime RCE (PHP2Shell + Dec 2026 Follow-ons)

> **For the AI hunting agent.** This file is your briefing. Read it fully before running queries.
> Companion files: `detections/google_secops/N1007–N1009*.yaral`, `detections/splunk/*.spl`, `playbooks/triage/T1190-php-runtime-rce.md`, `tests/php_runtime_rce_test_events.md`.
> Prepared: 2026-12-17 · Owner: Robert Clark · Treat everything below as of this date. Re-check vendor advisories before acting on version or CVE details.

---

## 0. Operating rules for the agent
1. **Read-only.** Run searches only. Do not modify saved searches, rules, lookups, indexes, or hosts.
2. **Never execute, fetch, or decode-and-run** any payload, URL, or file you find. Hash it and record it.
3. **Every claim needs evidence.** Cite the index/sourcetype or UDM fields, the time range, and the exact query you ran.
4. **Separate facts from inference.** Tag each finding `CONFIRMED` (direct log evidence), `LIKELY` (multiple weak signals), or `UNVERIFIED`.
5. **Hunt window:** default **2026-10-21T00:00Z → now**. PHP2Shell exploitation began the day patches shipped (Oct 21). Do not restrict the hunt to today.
6. If a data source below doesn't exist or returns 0 events for the whole window, report it as a **visibility gap**. Do not call it "clean".
7. Escalate immediately (stop and report) if you find a confirmed web shell, reverse shell, or credential access on any host.

---

## 1. Threat background (what you're hunting)

| Item | Detail |
|---|---|
| **PHP2Shell** | CVE-2026-109618 (memory corruption) and CVE-2026-109619 (stale global state / use-after-free). Both CVSS 9.2, unauthenticated RCE in the PHP runtime itself, so they hit any PHP app (WordPress, Laravel, MediaWiki, phpBB, etc.). Patched 2026-10-21 in 8.2.35 / 8.3.36 / 8.4.27 / 8.5.12. In CISA KEV since 2026-10-26/27. CrowdSec still reports active, at-scale exploitation of 109619 (last attack seen 2026-12-16). |
| **Dec 17 release** | Fixed builds: **8.2.37, 8.3.38, 8.4.29, 8.5.14, 8.6.1**. Key CVEs: **CVE-2026-129481** (9.2, UAF in session cleanup, an **incomplete fix for CVE-2026-109619**, so October-patched hosts are still exposed); **CVE-2026-129496** (9.2, UAF in timezone cache, unauthenticated, needs error logging to file plus specific diagnostics); **CVE-2026-129182** (9.2, UAF via `last_fatal_error_backtrace`, 8.5 only); **CVE-2026-150691** (9.2, memory corruption after a process is killed during compile); **CVE-2026-129291** (8.8, FPM worker → FPM master, **usually root**; no patch for 8.1.20–8.1.34); **CVE-2024-8928** (8.7, disk/inode DoS through leftover temp files). |
| **Nov release (related)** | **CVE-2026-129289**: PHP-FPM request smuggling (dates back to 5.6). Unread request body data becomes a forged FastCGI request, which can change PHP config (e.g. `auto_prepend_file`), bypass front-end routing, and run code as the FPM worker. Reproduced in labs with unauthenticated RCE; no confirmed in-the-wild use. **CVE-2026-115560**: session upload progress lets an unauthenticated request write attacker bytes into the session store. Combined with a session serializer mismatch (`php_serialize`/`php_binary` writer vs `php` reader), this becomes `unserialize()` on attacker data. |
| **Conflicting reports** | One outlet reports 15 CVEs in the Dec 17 release, including **CVE-2026-151070** (MySQL string handling → SQLi, 9.3). The Hacker News lists 6. Treat 151070 as `UNVERIFIED` until confirmed on php.net. |
| **Expected attacker flow** | Exploit request(s) → (often) a burst of worker crashes while defeating ASLR → code runs as the FPM/web user → `sh -c` downloader or reverse shell → web shell drop and/or `.user.ini`/`.htaccess` persistence → credential harvest (`.env`, `wp-config.php`) → (if 129291 applies) root via the FPM master. Commodity outcomes: cryptominers, botnet loaders, web shells for resale. |

---

## 2. Environment and data sources

| Need | Google SecOps (UDM) | Splunk |
|---|---|---|
| Process exec on Linux web hosts | `metadata.event_type="PROCESS_LAUNCH"` | `datamodel=Endpoint.Processes` (Sysmon for Linux EID 1 / auditd EXECVE / EDR) |
| File creation in web roots | `FILE_CREATION` | `datamodel=Endpoint.Filesystem` (Sysmon EID 11 / auditd `-w /var/www -p wa`) |
| Outbound network from web hosts | `NETWORK_CONNECTION` | `datamodel=Network_Traffic` / Sysmon EID 3 / firewall |
| Web access logs | `NETWORK_HTTP` (nginx/apache parsers) | `index=web` (adjust), CIM `Web` |
| php-fpm master log + kernel/syslog | `metadata.description` (parser-dependent, may be raw only) | `` `php_fpm_logs` `` macro |
| WAF / reverse proxy | WAF parser | WAF sourcetype |
| Asset inventory / PHP version | Entity graph / asset context | lookup if present |

**Known caveats**
- Access logs **do not contain request bodies**. Body-level indicators (e.g. `PHP_SESSION_UPLOAD_PROGRESS` multipart fields, smuggled FastCGI data) are only visible in WAF or full packet capture logs.
- Field collisions: `src_ip` in proxied setups is the load balancer. Use `X-Forwarded-For` / `http_x_forwarded_for` where parsed.
- Check for duplicate ingestion (same event through Cribl and a direct forwarder). Dedupe on event ID / `_raw` hash before counting.

---

## 3. Hunt hypotheses

Run in order. For each one, report: query run, time range, result count, top findings, and verdict.

### H1: Code execution as the web user (highest value)
PHP/web worker spawned a shell, downloader, interpreter, or network tool.
- Run **N1007** / `php_worker_spawns_shell_or_downloader.spl` over the full hunt window.
- Then widen the scope: **any** child of php-fpm/httpd/apache2/lsphp that isn't in the host's 30-day baseline.
```spl
| tstats summariesonly=true count min(_time) as first max(_time) as last values(Processes.process) as cmd
  from datamodel=Endpoint.Processes
  where (Processes.parent_process_name="php-fpm*" OR Processes.parent_process_name IN ("apache2","httpd") OR Processes.parent_process_name="lsphp*")
  by Processes.dest Processes.process_name
| rename Processes.* as *
| where first >= relative_time(now(),"-57d@d")
| sort - count
```
- Flag: rare process names, anything running from `/tmp`, `/dev/shm`, `/var/tmp`, or a web root.

### H2: Web shell / persistence drop
- Run **N1008** over the hunt window.
- Also hunt for persistence via config files: `.user.ini`, `.htaccess`, or `php.ini` written by the web user, or containing `auto_prepend_file` / `auto_append_file` / `AddType application/x-httpd-php` / `SetHandler`.
- Web-user crontab changes, new systemd user units, writes to `~www-data/.ssh/authorized_keys`.
- Hunt for files ending in `.php` with image-like names (`*.jpg.php`, `thumb*.php`, `*.ico.php`) or dot-prefixed (`/.something.php`).

### H3: Exploitation attempts (crashes + upstream errors)
- Run **N1009** over the hunt window.
- Correlate with the nginx side. FPM crashes show up as `502` and error-log lines like `upstream prematurely closed connection` / `recv() failed (104: Connection reset by peer) while reading response header from upstream`.
```spl
index=web (status=502 OR "upstream prematurely closed" OR "Connection reset by peer")
| bin _time span=5m
| stats count values(uri_path) as uris dc(src_ip) as srcs values(src_ip) as src_ip by _time host
| where count >= 10
```
- Strong signal: a burst of 502s from **few** source IPs against **one** URI, followed within minutes by H1 or H2 activity on the same host.

### H4: Outbound from web hosts (C2, payload fetch, miners)
- New outbound destinations from web servers, especially connections initiated by `www-data`/`nginx`/`apache` processes.
- Flag: raw IPs (no DNS), ports 4444/1337/8080/9001, mining-pool ports 3333/5555/7777/14444, paste sites, `raw.githubusercontent.com`, Telegram API.
```spl
| tstats summariesonly=true count min(_time) as first from datamodel=Network_Traffic
  where All_Traffic.src_category="web_server" OR All_Traffic.src IN (<web_host_ips>)
  by All_Traffic.src All_Traffic.dest All_Traffic.dest_port
| rename All_Traffic.* as *
| where first >= relative_time(now(),"-57d@d")
| sort - count
```
(Replace the `src` filter with your web-host asset lookup.)

### H5: Credential access after compromise
- Reads of `.env`, `wp-config.php`, `config.php`, `settings.php`, `LocalSettings.php`, or `database.yml` by **shell/interpreter processes** (not by php-fpm itself, which reads them legitimately).
- New DB connections from web hosts to unusual DB hosts, or DB auth from new sources using app creds.
- AWS: `GetCallerIdentity`, `ListBuckets`, or any CloudTrail call from a web host's instance role that is new in the window.

### H6: Privilege escalation through FPM master (CVE-2026-129291)
- Processes running as **root** whose parent chain includes php-fpm, other than the FPM master itself.
- On hosts with PHP 8.1.20–8.1.34 (no patch available), any H1 hit means you should assume root.

### H7: Scanning / recon for vulnerable versions
- Requests to `phpinfo.php`, `info.php`, `/test.php`, `?=PHPE9568F34-D428-11d2-A769-00AA001ACF42` style probes, or responses leaking `X-Powered-By: PHP/<version>`.
- Treat this as context only. It never makes a host compromised by itself.

---

## 4. Exposure enumeration (run alongside the hunts)
Build a host list with: hostname, PHP version, SAPI (fpm/mod_php/cgi), internet-facing (Y/N), app.
- Version below **8.2.37 / 8.3.38 / 8.4.29 / 8.5.14** → `EXPOSED (Dec 17)`
- Version below **8.2.35 / 8.3.36 / 8.4.27 / 8.5.12** → `EXPOSED (PHP2Shell, KEV)`. Highest priority.
- 8.1.x / ≤8.0 → `EOL`. No fixes; recommend upgrade or isolation.
- 8.2.x → note EOL **2026-12-31**.
Sources: `X-Powered-By` headers in web logs, EDR software inventory, package logs (`dpkg`/`rpm` events), or the CMDB.

---

## 5. Verdict logic

| Evidence | Verdict |
|---|---|
| H1 hit with downloader/reverse-shell command line | **Compromised.** Escalate now. |
| H2 web shell with obfuscated code, or `auto_prepend_file` added | **Compromised.** Escalate now. |
| H3 crash/502 burst followed within 30 min by H1/H2/H4 on the same host | **Compromised.** Escalate now. |
| H3 alone, host on vulnerable version | **Attempted, exposed.** Patch urgently and monitor. |
| H3 alone, host patched to Dec 17 builds | **Attempted, likely unsuccessful.** |
| H4 new outbound only, no H1/H2 | **Suspicious.** Needs human review. |
| No hits, but data source missing | **Visibility gap.** Not clean. |

---

## 6. Known false positives (don't escalate on these alone)
- `sh -c /usr/sbin/sendmail -t -i` from PHP `mail()`.
- `exec()` calls to ImageMagick (`convert`), ghostscript, ffmpeg, git, or wkhtmltopdf by known apps.
- CMS core/plugin/theme updates that create many `.php` files at once. Check for a change ticket, and whether >20 files were written in one burst by the web user.
- Laravel `storage/framework/views/<sha1>.php` and Symfony `var/cache/` compiled files.
- Control panels (cPanel/Plesk/Froxlor) running shell helpers.
- php-fpm crashes from buggy extensions: steady rate, long uptime before the crash, many source IPs and many URIs.

---

## 7. Required output format

```markdown
# PHP RCE Hunt Report: <date range>
## Summary
- Hosts in scope: N | Exposed (KEV): N | Exposed (Dec 17): N | EOL: N
- Verdicts: Compromised N | Attempted N | Suspicious N | Visibility gaps N
## Escalations (if any): host, evidence, timestamp, query
## Findings by hypothesis (H1–H7)
- Query, time range, count, top results, verdict, confidence tag
## Exposure table
| host | php_version | sapi | internet_facing | status |
## IOCs observed (not executed)
| type | value | first_seen | host | source query |
## Visibility gaps
## Recommended next actions (patch, isolate, tune exclusions with owner/review date)
```

---

## 8. References
- PHP changelog / release notes: https://www.php.net/ChangeLog-8.php
- CISA KEV: https://www.cisa.gov/known-exploited-vulnerabilities-catalog
- The Hacker News, Dec 17 release: https://thehackernews.com/2026/12/php-patches-four-potential-rce-flaws.html
- CrowdSec PHP tracker: https://tracker.crowdsec.net/vendors/PHP
- watchTowr PHP2Shell: https://watchtowr.com/intelligence/php-remote-code-execution-php2shell/
- Beazley Security advisory: https://labs.beazley.security/advisories/BSL-A1233
