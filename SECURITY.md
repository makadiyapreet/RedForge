# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 1.2.x   | ✅ Active |
| 1.1.x   | ✅ Security fixes only |
| < 1.1   | ❌ End of life |

## Reporting a Vulnerability

If you discover a security vulnerability in RedForge itself, **please do not open a public GitHub issue.**

Instead, report it responsibly:

1. **Email**: Send details to the maintainer directly
2. **Include**:
   - Description of the vulnerability
   - Steps to reproduce
   - Impact assessment
   - Suggested fix (if any)

### What to Expect

- **Acknowledgment**: Within 48 hours
- **Assessment**: Within 7 days
- **Fix**: Critical issues within 14 days, others within 30 days
- **Credit**: You will be credited in the changelog (unless you prefer anonymity)

## Scope

The following are in scope for security reports:

- Authentication/authorization bypass in RedForge's own endpoints
- SQL injection in RedForge's database queries
- XSS in the RedForge dashboard
- SSRF via RedForge's scanning engine
- Information disclosure from RedForge's API
- Dependency vulnerabilities in RedForge's packages

## Out of Scope

- Vulnerabilities found by RedForge in *target* applications (that's the tool working correctly)
- Issues requiring physical access to the server
- Social engineering attacks

## Ethical Use

RedForge is designed for **authorized security testing only**. See [ETHICS_AND_SCOPE.md](ETHICS_AND_SCOPE.md) for our authorized-use policy.
