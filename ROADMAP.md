# Roadmap

## Design rules

These hold for every change. Breaking one is a security bug (see [SECURITY.md](SECURITY.md)).

1. Never call the `git` binary on a scanned repo. `.git/config` can set `core.fsmonitor`, which runs on `git status`, or `core.pager`, which runs on `git log`. dontrun reads `.git` with its own object reader and dulwich's parsers, never with dulwich's porcelain or commit functions, which run hooks.
2. Read zips in place without extracting them. The defaults are 50 MB per file, 500 MB in total, 100,000 entries and a compression ratio of 100:1, and flags can raise each one. Symlinks are listed, never followed.
3. The only runtime dependency is dulwich.
4. Every check reads through one read-only `FileTree` interface, so a folder, a zip and a git commit look the same to it.
5. Every finding uses a rule from `src/dontrun/rules.py`, and `docs/rules.md` is generated from that file.

## Done in 0.1.0

- Git hooks, `.git/config` commands, `.gitattributes` drivers and `.gitmodules`.
- Every check on every branch and tag, read from the object store.
- VS Code, dev container and JetBrains tasks and settings.
- Claude Code, Cursor, VS Code, Gemini CLI, Roo and Kiro hooks and MCP servers.
- npm, yarn and pnpm install-time code, and Python build and import-time code.
- Content patterns, indicators from known fake job interview campaigns, and fake file types.
- `dontrun explain`, `dontrun demo`, JSON output with a schema, and filters.

## Done in 0.2.0

- `.envrc` files, which direnv runs when you `cd` into the folder.
- docker compose files that mount the home folder, credentials, the host's root or the Docker socket.
- `dontrun harden`, which reports missing git, editor, shell prompt, package manager, direnv, mise and AI agent settings.
- A rule for projects that turn install scripts back on.
- SARIF output for GitHub code scanning.

## Done in 0.3.0

- Known npm malware from the GitHub Advisory Database, checked offline against package files and lockfiles.
- Payloads hidden in fake fonts, images, 3D models and media files, and the loaders that read and run them.
- Fewer false alarms on normal projects, for install hooks that a project install doesn't reach, test fixtures, minified bundles, committed virtualenvs and tool config in subfolders.

## Next

- A GitHub Action that scans pull requests for newly added files that run on their own, such as a `postinstall` script, a folder-open task or an agent hook.
- `dontrun watch`, which scans new zips and project folders in Downloads ([#8](https://github.com/wubeZ/dontrun/issues/8)).
- `dontrun harden --apply` to make the changes after a backup, and checks for more agents such as Cursor and Gemini CLI ([#9](https://github.com/wubeZ/dontrun/issues/9)).
- Scanning a repository URL without cloning it ([#10](https://github.com/wubeZ/dontrun/issues/10)).
- A web page that scans a zip in the browser, with nothing uploaded ([#11](https://github.com/wubeZ/dontrun/issues/11)).
- A "Scan with dontrun" action in the file manager ([#12](https://github.com/wubeZ/dontrun/issues/12)).
- A scan before an AI coding agent starts in a project ([#13](https://github.com/wubeZ/dontrun/issues/13)).

Suggestions are welcome as issues. A missed detection with a defanged sample is the most useful kind.

## Standards

- Commits follow Conventional Commits 1.0.0, versions follow SemVer 2.0.0, and the changelog follows Keep a Changelog 1.1.0.
- Package metadata follows PEP 621 with an SPDX license expression (PEP 639), and the package ships `py.typed` (PEP 561).
- Releases use PyPI Trusted Publishing with PEP 740 attestations, plus GitHub artifact attestations for the files on the GitHub release.
- The repo aims for a high OpenSSF Scorecard score and the OpenSSF Best Practices "passing" badge.
- JSON output has a JSON Schema (draft 2020-12). SARIF output follows SARIF 2.1.0 and is tested against the OASIS schema.
- Color output honors `NO_COLOR`.
