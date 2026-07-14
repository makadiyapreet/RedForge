# RedForge — Module Reference

> Complete documentation for every scan module in RedForge.

---

## Vulnerability Detection Modules (28)

### `sqli` — SQL Injection
| Property | Value |
|----------|-------|
| **OWASP** | A03:2021 Injection |
| **Severity** | Critical |
| **CWE** | CWE-89 |
| **Technique** | Error-based, boolean-blind, time-based SQL injection |
| **Payloads** | `'`, `' OR 1=1--`, `1' AND SLEEP(5)--`, union-based |

### `xss` — Cross-Site Scripting
| Property | Value |
|----------|-------|
| **OWASP** | A03:2021 Injection |
| **Severity** | High |
| **CWE** | CWE-79 |
| **Technique** | Context-aware reflected XSS (HTML, attribute, JS, URL contexts) |

### `command_injection` — OS Command Injection
| Property | Value |
|----------|-------|
| **OWASP** | A03:2021 Injection |
| **Severity** | Critical |
| **CWE** | CWE-78 |
| **Technique** | Time-based (`sleep`, `ping`) + output-based (`id`, `whoami`) |

### `crlf_injection` — HTTP Response Splitting
| Property | Value |
|----------|-------|
| **OWASP** | A03:2021 Injection |
| **Severity** | Medium |
| **CWE** | CWE-113 |
| **Technique** | CRLF injection via `%0d%0a`, double-encoding, unicode bypasses |

### `csrf` — Cross-Site Request Forgery
| Property | Value |
|----------|-------|
| **OWASP** | A01:2021 Broken Access Control |
| **Severity** | Medium |
| **CWE** | CWE-352 |
| **Technique** | Token presence, uniqueness, validation checks |

### `jwt` — JWT Security Audit
| Property | Value |
|----------|-------|
| **OWASP** | A07:2021 Auth Failures |
| **Severity** | High |
| **CWE** | CWE-347 |
| **Technique** | `alg:none`, weak secret brute-force, algorithm confusion (RS→HS) |

### `idor` — Insecure Direct Object Reference
| Property | Value |
|----------|-------|
| **OWASP** | A01:2021 Broken Access Control |
| **Severity** | High |
| **CWE** | CWE-639 |
| **Technique** | Sequential ID enumeration on resource endpoints |

### `directory_traversal` — Path Traversal / LFI
| Property | Value |
|----------|-------|
| **OWASP** | A01:2021 Broken Access Control |
| **Severity** | High |
| **CWE** | CWE-22 |
| **Technique** | `../../etc/passwd`, encoding bypasses, Windows paths |

### `http_method_tampering` — HTTP Verb Tampering
| Property | Value |
|----------|-------|
| **OWASP** | A01:2021 Broken Access Control |
| **Severity** | Medium |
| **CWE** | CWE-650 |
| **Technique** | PUT, DELETE, TRACE + `X-HTTP-Method-Override` bypass |

### `ssrf` — Server-Side Request Forgery
| Property | Value |
|----------|-------|
| **OWASP** | A10:2021 SSRF |
| **Severity** | Critical |
| **CWE** | CWE-918 |
| **Technique** | Cloud metadata endpoints, internal service probing |

### `xxe_scanner` — XML External Entity
| Property | Value |
|----------|-------|
| **OWASP** | A05:2021 Security Misconfiguration |
| **Severity** | High |
| **CWE** | CWE-611 |
| **Technique** | File read, SSRF via XXE, Billion Laughs DoS |

### `file_upload` — Unrestricted File Upload
| Property | Value |
|----------|-------|
| **OWASP** | A04:2021 Insecure Design |
| **Severity** | High |
| **CWE** | CWE-434 |
| **Technique** | MIME type bypass, double extension, SVG XSS, polyglot |

### `otp_bypass` — OTP Bypass
| Property | Value |
|----------|-------|
| **OWASP** | A07:2021 Auth Failures |
| **Severity** | High |
| **CWE** | CWE-307 |
| **Technique** | Rate limiting check, response oracle, brute-force feasibility |

### `auth_bruteforce` — Authentication Brute-Force Check
| Property | Value |
|----------|-------|
| **OWASP** | A07:2021 Auth Failures |
| **Severity** | Medium |
| **CWE** | CWE-307 |
| **Technique** | Lockout/rate-limit verification (defensive posture check) |

### `open_redirect` — Open Redirect
| Property | Value |
|----------|-------|
| **OWASP** | A01:2021 Broken Access Control |
| **Severity** | Medium |
| **CWE** | CWE-601 |
| **Technique** | URL redirect bypass payloads in redirect parameters |

### `cors_misconfig` — CORS Misconfiguration
| Property | Value |
|----------|-------|
| **OWASP** | A05:2021 Security Misconfiguration |
| **Severity** | Medium |
| **CWE** | CWE-942 |
| **Technique** | Origin reflection, null origin, wildcard, subdomain bypass |

### `clickjacking` — Clickjacking
| Property | Value |
|----------|-------|
| **OWASP** | A05:2021 Security Misconfiguration |
| **Severity** | Medium |
| **CWE** | CWE-1021 |
| **Technique** | X-Frame-Options + CSP frame-ancestors audit |

### `security_headers` — Security Headers Audit
| Property | Value |
|----------|-------|
| **OWASP** | A05:2021 Security Misconfiguration |
| **Severity** | Medium |
| **CWE** | CWE-693 |
| **Technique** | CSP, HSTS, X-Content-Type-Options, Referrer-Policy, Permissions-Policy |

### `cookie_security` — Cookie Security Audit
| Property | Value |
|----------|-------|
| **OWASP** | A05:2021 Security Misconfiguration |
| **Severity** | Medium |
| **CWE** | CWE-614 |
| **Technique** | Secure, HttpOnly, SameSite, Path, Domain attribute audit |

### `tls_audit` — TLS/SSL Configuration Audit
| Property | Value |
|----------|-------|
| **OWASP** | A02:2021 Cryptographic Failures |
| **Severity** | Medium |
| **CWE** | CWE-326 |
| **Technique** | Certificate validity, protocol versions, cipher strength, HSTS |

### `verbose_error_scanner` — Verbose Error Detection
| Property | Value |
|----------|-------|
| **OWASP** | A05:2021 Security Misconfiguration |
| **Severity** | Medium |
| **CWE** | CWE-209 |
| **Technique** | Detects stack traces, debug info across Python/PHP/Java/.NET/Node.js |

### `secrets_pattern_scanner` — Secrets in Source
| Property | Value |
|----------|-------|
| **OWASP** | A02:2021 Cryptographic Failures |
| **Severity** | High |
| **CWE** | CWE-798 |
| **Technique** | 24 regex patterns for API keys, tokens, credentials in JS bundles |

### `default_credentials_checker` — Admin Panel Detection
| Property | Value |
|----------|-------|
| **OWASP** | A07:2021 Auth Failures |
| **Severity** | Medium |
| **CWE** | CWE-798 |
| **Technique** | Probes 40+ admin, debug, API documentation endpoints |

### `graphql_introspection` — GraphQL Schema Exposure
| Property | Value |
|----------|-------|
| **OWASP** | A01:2021 Broken Access Control |
| **Severity** | Medium |
| **CWE** | CWE-200 |
| **Technique** | Introspection queries on 8 common GraphQL paths |

### `api_versioning_scanner` — Legacy API Discovery
| Property | Value |
|----------|-------|
| **OWASP** | A01:2021 Broken Access Control |
| **Severity** | Low |
| **CWE** | CWE-1059 |
| **Technique** | Tests v1-v5 version patterns across common endpoint names |

### `cache_poisoning_indicator` — Web Cache Poisoning
| Property | Value |
|----------|-------|
| **OWASP** | A05:2021 Security Misconfiguration |
| **Severity** | Medium |
| **CWE** | CWE-444 |
| **Technique** | Tests 8 unkeyed headers for reflection in cacheable responses |

### `subdomain_takeover_checker` — Subdomain Takeover
| Property | Value |
|----------|-------|
| **OWASP** | A05:2021 Security Misconfiguration |
| **Severity** | High |
| **CWE** | CWE-284 |
| **Technique** | Checks 29 cloud service CNAME fingerprints for dangling DNS |

### `dependency_scanner` — Client-Side Dependency Audit
| Property | Value |
|----------|-------|
| **OWASP** | A06:2021 Vulnerable Components |
| **Severity** | Medium |
| **CWE** | CWE-1104 |
| **Technique** | Detects 11 JS libraries, checks against built-in CVE database |

---

## Reconnaissance Modules (12)

### `subdomain_enum` — Subdomain Enumeration
Certificate transparency (crt.sh) + DNS brute-force discovery.

### `tech_fingerprint` — Technology Fingerprinting
CMS/framework/server detection via headers, cookies, meta tags, paths.

### `endpoint_discovery` — Endpoint Discovery
JS bundle parsing + robots.txt + sitemap.xml path extraction.

### `shodan` — Shodan Integration
Exposed services and ports from Shodan (requires API key in `.env`).

### `wayback_recon` — Wayback Machine Recon
Historical URL discovery from archive.org.

### `git_leak_scanner` — Git/Config Leak Scanner
Checks for exposed `.git`, `.env`, config files, database backups.

### `robots_sitemap` — Robots.txt & Sitemap Parser
Parses robots.txt disallowed paths + sitemap.xml URL extraction.

### `dns_recon` — DNS Record Enumeration
MX, TXT, NS, CNAME, SOA records + SPF/DMARC email security audit.

### `cms_detector` — CMS Detection
WordPress, Joomla, Drupal, Magento, Shopify + plugin enumeration.

### `port_scanner` — Port Scanner
Top 25 web ports with banner grabbing + risky service alerts.

### `email_harvester` — Email & Contact Harvester
Email, phone, social media extraction from target pages.

### `waf_detector` — WAF Fingerprinting
Detects 10 WAF vendors: Cloudflare, AWS WAF, Akamai, Imperva, Sucuri, ModSecurity, F5, Barracuda, Fortinet, DDoS-Guard.
