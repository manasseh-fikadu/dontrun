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
uv run dontrun path/to/folder --no-branches   # skip branches and tags
```

Exit codes: 0 means nothing was found, 1 means warnings, 2 means at least one
critical finding, and 3 means dontrun couldn't scan the target.

## What it checks so far

Critical means code runs without you choosing to run it, or the file has
no honest reason to look the way it does. Warning means code runs on a
normal action, such as an install, or that dontrun couldn't look.

- Git: hooks shipped in any `.git/hooks` folder (always critical, since a
  clone never brings them), suspicious hooks in committed hook folders such
  as `.husky`, `.git/config` keys that git runs as commands, custom
  `.gitattributes` drivers, and hostile `.gitmodules` paths and URLs.
- Editors: VS Code tasks that run on folder open, settings that point VS
  Code at a program the project ships, terminal variables such as
  `NODE_OPTIONS`, dev container commands and home folder mounts, and
  JetBrains startup tasks and file watchers.
- AI agents: Claude Code hooks and command settings, `enableAllProjectMcpServers`,
  MCP servers for Claude Code, Cursor, VS Code, Gemini CLI, Roo and Kiro, and
  Cursor and Gemini hooks.
- JavaScript: install scripts (following `npm run` chains), git and URL
  dependencies, `.npmrc` program settings and registries, `yarnPath`,
  `.pnpmfile.cjs`, and shipped `node_modules`.
- Python: `setup.py`, suspicious `conftest.py`, `.pth` import lines,
  `sitecustomize.py`, in-tree build backends, hatch, poetry and pdm build
  hooks, and package indexes other than PyPI.
- Branches and tags: every check also runs on every branch and tag in each
  `.git` folder, read from the object store without checking anything out.
  A finding that's only on a branch names it, since checking that branch out
  brings the file in. Commits that hold `.git` or `..` paths are critical.
- Zips: `..` or absolute paths, symlinks that point outside the project,
  password-protected entries, and zip bombs.

## Development

```sh
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run pyright
```
