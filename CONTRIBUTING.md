# Contributing

```sh
uv sync --locked
uv run --locked pytest
uv build --no-sources
```

CI runs these commands on macOS and Linux with Python 3.12, 3.13 and 3.14. It publishes nothing.

- Use only synthetic servers in tests, on ephemeral `127.0.0.1` ports. Never use a live service, a real browser, a real
  credential store, a real service manager or a fixed port.
- Mark each test that uses a port with `loopback`. In a sandbox without that permission, run
  `uv run pytest -m "not loopback"`.
- To simulate a platform, change only the module under test, never `sys.platform`. Others would call functions that the
  real system doesn't have, or skip its checks.
- Put fakes in `tests/` only. Tests must pass with the umasks 022 and 077, and without the installed command.
- The gateway depends on details of the pinned `mcp` version. Run all tests before you change it.
- An error or log entry must never quote a request, a URL, a token or the message of another error.
- A call that can change something is sent at most once.
- Describe changes for users in [CHANGELOG.md](CHANGELOG.md). Commands in the README and in `docs/` are checked by
  tests.
- A new template needs exact names, its assumptions and scopes in the file, and the tests in `tests/test_init.py`.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).
