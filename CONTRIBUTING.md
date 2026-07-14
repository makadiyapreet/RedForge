# Contributing to RedForge

Thank you for your interest in contributing to RedForge! This guide will help you get started.

## Getting Started

### Prerequisites

- Python 3.11+
- Node.js 18+
- Git

### Local Development Setup

```bash
# Clone the repository
git clone https://github.com/your-username/RedForge.git
cd RedForge

# Backend setup
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Frontend setup
cd frontend
npm install
cd ..

# Copy environment config
cp .env.example .env

# Start development servers
# Terminal 1: Backend
uvicorn backend.main:app --reload --host 0.0.0.0 --port 8000

# Terminal 2: Frontend
cd frontend && npm run dev
```

## How to Contribute

### Writing a New Scan Module

RedForge uses a plugin architecture. To add a new vulnerability scanner:

1. Create a new file in `backend/modules/` (vulnerability) or `backend/recon/` (reconnaissance)
2. Extend the `BaseModule` class from `backend/core/plugin_loader.py`
3. Implement the required `run()` method

**Template:**

```python
"""
RedForge — Module Name
Brief description of what it checks.
OWASP AXX:2021 — Category Name
"""

from backend.core.plugin_loader import BaseModule


class YourModule(BaseModule):
    MODULE_NAME = "your_module_name"           # Unique identifier
    MODULE_CATEGORY = "OWASP Category"         # e.g., "Injection", "Security Misconfiguration"
    MODULE_DESCRIPTION = "What this module does"
    OWASP_MAPPING = "AXX:2021 Category"
    DEFAULT_SEVERITY = "medium"                # critical, high, medium, low, info

    async def run(self, target_url: str, config: dict | None = None) -> list[dict]:
        self.status = "running"
        self._log(f"Starting scan against {target_url}")

        # Your scanning logic here
        # Use self.request_engine.get/post for HTTP requests
        # Use self.update_progress(0.0 to 1.0) for progress updates
        # Use self.add_finding(...) to report vulnerabilities

        self.status = "completed"
        self.update_progress(1.0)
        return self.findings
```

**Key methods available:**

| Method | Description |
|--------|-------------|
| `self.request_engine.get(url)` | Rate-limited GET request |
| `self.request_engine.post(url, **kwargs)` | Rate-limited POST request |
| `self.update_progress(float)` | Update scan progress (0.0 to 1.0) |
| `self.add_finding(title, description, severity, evidence, remediation)` | Report a finding |
| `self._log(message)` | Log a message |

### Code Style

- **Python**: Follow PEP 8. Use type hints where possible.
- **JavaScript/React**: Use ESLint + Prettier defaults.
- **Commits**: Use conventional commit messages:
  - `feat:` New feature
  - `fix:` Bug fix
  - `docs:` Documentation
  - `refactor:` Code refactoring
  - `test:` Adding tests

### Pull Request Process

1. Fork the repository
2. Create a feature branch (`git checkout -b feat/my-feature`)
3. Make your changes with clear, atomic commits
4. Ensure all tests pass
5. Submit a pull request with a clear description

## Reporting Bugs

Please open a GitHub issue with:
- Steps to reproduce
- Expected behavior
- Actual behavior
- Environment details (OS, Python version, Node version)

## Security Vulnerabilities

See [SECURITY.md](SECURITY.md) for our responsible disclosure policy.

## License

By contributing, you agree that your contributions will be licensed under the project's license.
