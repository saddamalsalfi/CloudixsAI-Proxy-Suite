# CloudixsAI Proxy Wordlists

Professional wordlists for web application security testing.
Organized by attack type for use with Intruder, Scanner, and Repeater.

## Contents

| File | Contents | Typical Use |
|------|----------|-------------|
| `common.txt` | Basic credentials, SQLi, XSS, path traversal | Quick sanity checks |
| `usernames.txt` | 200+ usernames | Authentication fuzzing |
| `passwords.txt` | 500+ passwords | Password bruteforce |
| `sqli_payloads.txt` | SQL injection payloads (error, boolean, time, union) | Database testing |
| `xss_payloads.txt` | Cross-site scripting payloads | XSS testing |
| `lfi_rfi.txt` | Local/Remote file inclusion | File inclusion testing |
| `rce.txt` | Remote code execution payloads | Command injection |
| `ssti.txt` | Server-side template injection | Template engine testing |
| `open_redirect.txt` | Open redirect bypasses | Redirect testing |
| `crlf.txt` | CRLF / HTTP header injection | Header injection |
| `ssrf.txt` | Server-side request forgery | SSRF testing |
| `nosqli.txt` | NoSQL injection payloads | MongoDB/NoSQL testing |
| `xxe.txt` | XML External Entity payloads | XXE testing |
| `api_endpoints.txt` | Common API paths | API discovery |
| `jwt_attacks.txt` | JWT attack payloads | Token manipulation |
| `cors.txt` | CORS misconfiguration checks | Cross-origin testing |
| `ldap.txt` | LDAP injection payloads | Directory service testing |
| `prototype_pollution.txt` | Prototype pollution | JS object pollution |
| `subdomains.txt` | Common subdomains | Subdomain enumeration |
| `request_smuggling.txt` | HTTP request smuggling | CL/TE attacks |

## Usage

```bash
# In Intruder: Load the wordlist file for the payload position
# In Scanner: Payloads are automatically loaded by type
```

## Sources & References

- [PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings)
- [SecLists](https://github.com/danielmiessler/SecLists)
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
- [PortSwigger Research](https://portswigger.net/research)

## Warning

> Use these payloads only on systems you own or have explicit permission to test.
> Unauthorized scanning may be illegal in your jurisdiction.