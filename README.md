# dontrun

Scan a folder or zip for code that would run on its own when you open,
install, test or commit it. dontrun only reads files. It never runs git or
anything else from the project, and it reads zips in place without
extracting them.

Status: early development, not released yet. See [PLAN.md](PLAN.md).

## Usage

```sh
uv run dontrun path/to/assessment.zip
uv run dontrun path/to/folder --json
```

Exit codes: 0 means nothing was found, 1 means warnings, 2 means at least one
critical finding, and 3 means dontrun couldn't scan the target.

## What it checks so far

- Git hooks in any `.git/hooks` folder, including in nested repos and in zips
  that wrap the project in a top-level folder.
- Keys in `.git/config` and `.git/config.worktree` that git runs as commands,
  such as `core.fsmonitor`, `core.pager`, `core.hooksPath` and filter drivers.
- Hostile zip entries: `..` or absolute paths, symlinks that point outside the
  project, password-protected entries, and zip bombs.

## Development

```sh
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run pyright
```
