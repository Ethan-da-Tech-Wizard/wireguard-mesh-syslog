# Contributing to wireguard-mesh-syslog

Thank you for your interest in contributing to **wireguard-mesh-syslog**!

## Core Principles

1. **Zero External Dependencies:** All runtime code and unit tests must use only the Python 3.10+ standard library.
2. **Fail-Closed Security Posture:** Changes must preserve strict WireGuard interface binding, transport-layer IP allowlisting (`verify_request`), and CWE-117 ANSI/control-character sanitization.
3. **Clear Documentation:** Every Python module, class, function, and method must include descriptive docstrings and inline comments explaining non-obvious invariants (see [MAGI_BIBLE.md](MAGI_BIBLE.md) and [MAGI_LOOK_HERE.md](MAGI_LOOK_HERE.md)).

## Development Workflow

1. Fork the repository and create a feature or fix branch from `main`.
2. Make your changes and add or update unit tests in `scripts/test_mesh_log_receiver.py`.
3. Run the local verification checks before opening a pull request:
   ```sh
   python3 -B -m compileall -q scripts
   python3 -B -m unittest discover -s scripts -v
   ```
4. Keep pull requests focused, small, and accompanied by a clear explanation of the problem solved and how it was tested.

## Code Style & Hygiene

- Follow PEP 8 formatting and type annotations where practical.
- Never commit secrets, WireGuard private keys, personal paths/hostnames, or live host log files.

## License

By contributing, you agree that your contributions will be licensed under the project's [MIT License](LICENSE).
