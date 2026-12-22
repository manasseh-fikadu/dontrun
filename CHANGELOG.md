# Changelog

All notable changes to dontrun are listed here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-22

### Added

- Scan a folder or zip without running or extracting anything. Exit codes
  are 0 (clean), 1 (warnings), 2 (critical) and 3 (couldn't scan).
- Git checks: hooks shipped in `.git/hooks`, suspicious committed hook
  folders, `.git/config` keys that run commands, `.gitattributes` drivers,
  and hostile `.gitmodules`.
- Editor checks for VS Code, dev containers and JetBrains, AI agent checks
  for Claude Code, Cursor, VS Code, Gemini CLI, Roo and Kiro, and
  JavaScript and Python install-time checks.
- Every check also runs on every branch and tag, read from the object store
  without checking anything out.
- Content patterns, indicators from known fake job interview campaigns, and
  fake file types.
- `dontrun explain`, `dontrun demo`, `--min-severity`, `--exclude` and
  `--no-branches`.
- JSON output with a `schema_version` and a JSON Schema in `docs/`.

### Tested

- The defanged copy of the Upwork sample, in the test suite and in
  `dontrun demo`.
- No false criticals across about 20 real projects on macOS.
- Not yet tested against a large set of real malicious repos. Detection is
  only as good as the rules in `docs/rules.md`.

[Unreleased]: https://github.com/wubeZ/dontrun/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/wubeZ/dontrun/releases/tag/v0.1.0
