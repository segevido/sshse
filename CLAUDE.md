# CLAUDE.md

This file provides guidance for AI assistants working with the sshse codebase.

## Project Overview

**sshse** (SSH Session Manager) is a Python CLI application for managing SSH workflows. It provides an interactive session launcher with persistent history, encrypted credential storage, and an architecture designed to support future inventory management and multi-host execution.

- **Version**: 0.2.0
- **Python**: 3.11+
- **License**: MIT
- **CLI Framework**: Typer

## Codebase Structure

```
sshse/
├── adapters/          # Future SSH backend implementations (placeholder)
├── cli/               # Typer CLI entry points
│   ├── app.py         # Main CLI entry point and routing
│   ├── creds.py       # Credential store subcommands (init, add, list, remove, rotate-key, export)
│   ├── config.py      # Configuration subcommands
│   ├── history_browser.py  # Interactive history browser TUI
│   ├── ssh_launcher.py     # SSH session launcher
│   └── _shared.py     # Shared CLI utilities
├── config/            # Configuration models (planned)
├── core/              # Domain logic
│   ├── credentials.py # Encrypted credential store (AES-256-GCM + Argon2id)
│   ├── history.py     # Connection history persistence
│   └── interfaces.py  # Protocol definitions (SSHClient, Inventory, Result)
├── plugins/           # Extension points (placeholder)
├── paths.py           # Filesystem location utilities
├── __init__.py        # Package version
└── __main__.py        # Module entry point
tests/
├── conftest.py        # Shared pytest configuration (auto-marks unit tests)
├── unit/              # Unit tests (100% coverage required)
└── system/            # End-to-end CLI tests via subprocess
    ├── conftest.py    # System test fixtures (run_cli, ssh_backend)
    └── ssh_backend.py # OpenSSH test backend
docs/
├── commands/          # CLI command documentation
└── testing/           # Testing strategy documentation
```

## Development Setup

```bash
# Clone and setup
git clone https://github.com/segevido/sshse.git
cd sshse
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'

# Enable pre-commit hooks (recommended)
pre-commit install
```

## Commands Reference

### Running the CLI

```bash
sshse                      # Launch interactive history browser
sshse user@host            # Direct connection to host
sshse --version            # Show version
sshse creds init           # Initialize credential store
sshse creds add --username alice --host example.com
sshse creds list --json
sshse config               # Configuration management
```

### Development Commands

```bash
# Linting and formatting
ruff check .               # Linting (E, F, I, UP, B, SIM, A rules)
black .                    # Code formatting (100 char line length)
mypy sshse                 # Type checking

# Security scanning
bandit -r sshse -q

# Testing
pytest -m unit             # Unit tests only
pytest -m system           # System tests only
pytest                     # All tests

# Coverage (100% required for unit tests)
pytest -m unit --cov=sshse --cov-report=term-missing --cov-fail-under=100
```

## Code Conventions

### Style

- **Line length**: 100 characters (configured in Black and Ruff)
- **Python version**: 3.11+ features allowed (use `from __future__ import annotations`)
- **Import order**: stdlib, third-party, first-party (`sshse.*`)
- **Type hints**: Required for all public APIs; mypy strict optional enabled

### Patterns

- **Dataclasses with slots**: Use `@dataclass(slots=True)` for domain objects
- **Explicit `__all__`**: Define exports in each module
- **Error handling**: Custom exception hierarchy (`CredentialStoreError`, `InvalidKeyError`, etc.)
- **Path handling**: Use `pathlib.Path`, support `SSHSE_DATA_DIR` env override for testing
- **Secrets**: Zero memory after use via `_zero_bytes()` helper

### CLI Conventions

- Use Typer with explicit type annotations
- Provide `--help` for all commands
- Return non-zero exit codes on failure
- Use `typer.echo()` for output, `err=True` for errors

## Testing

### Test Markers

- `@pytest.mark.unit` - Auto-applied to all tests not marked as system
- `@pytest.mark.system` - End-to-end CLI tests via subprocess

### Unit Tests

- Located in `tests/unit/`
- **100% coverage required** (`--cov-fail-under=100`)
- Use `tmp_path` fixture for file system operations
- Use `monkeypatch` for environment and dependency injection

### System Tests

- Located in `tests/system/`
- Run via `pytest -m system`
- Use `run_cli` fixture to invoke CLI as subprocess
- Isolated via `SSHSE_DATA_DIR` environment variable
- `ssh_backend` fixture provides real OpenSSH server for connectivity tests

### Writing Tests

```python
# Unit test example
def test_feature(tmp_path: Path) -> None:
    """Docstring describes what is being tested."""
    store = CredentialStore(path=tmp_path / "creds.json")
    store.initialize_with_passphrase("secret")
    assert store.is_initialized()

# System test example
@pytest.mark.system
def test_cli_version(run_cli) -> None:
    result = run_cli(["--version"])
    assert result.returncode == 0
    assert "0.2.0" in result.stdout
```

## Key Components

### CredentialStore (`sshse/core/credentials.py`)

Encrypted credential storage with:
- AES-256-GCM encryption
- Argon2id key derivation (passphrase) or HKDF (SSH key)
- Atomic writes with restricted permissions (0o600)
- Key rotation support between derivation types

### HistoryStore (`sshse/core/history.py`)

Connection history with:
- JSON persistence in platform-specific data directory
- Deduplication by (hostname, username, port)
- Automatic truncation (default 128 entries)
- UTC timestamps

### Interfaces (`sshse/core/interfaces.py`)

Protocol definitions for future extensibility:
- `SSHClient` - run, put, get operations
- `Inventory` - host resolution by name, group, tags
- `Result` - structured operation results

## CI/CD

GitHub Actions workflow (`.github/workflows/ci.yml`):
1. **Lint job**: Black, Ruff, mypy, Bandit
2. **Test job**: pytest on Python 3.11 and 3.12
   - Unit tests with 100% coverage
   - System tests (separate step)

## Environment Variables

| Variable | Purpose |
|----------|---------|
| `SSHSE_DATA_DIR` | Override data directory (used in tests) |

## Pre-commit Hooks

Configured in `.pre-commit-config.yaml`:
1. Black (formatting)
2. Ruff (linting)
3. mypy (type checking)
4. Bandit (security)
5. pytest (tests with coverage)

## Common Tasks

### Adding a New CLI Command

1. Create command function in appropriate `sshse/cli/` module
2. Register with Typer app using `@app.command()` decorator
3. Add unit tests in `tests/unit/`
4. Add system tests if end-to-end behavior matters
5. Update documentation if user-facing

### Adding a New Core Feature

1. Implement in `sshse/core/` with type hints
2. Define `__all__` exports
3. Write comprehensive unit tests (100% coverage)
4. Add integration with CLI if applicable

### Debugging

- Use `SSHSE_DATA_DIR` to isolate test data
- Check `~/.local/share/sshse/` (Linux) or `~/Library/Application Support/sshse/` (macOS) for runtime data
- Credential store: `credentials.json`
- History: `history.json`
