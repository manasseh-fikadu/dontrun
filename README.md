# dontrun

Check a repo or zip for code that runs on its own before you open, install, test or commit it. dontrun only reads files. It never runs git or anything else from the project, and it reads zips without extracting them.

[Rules](https://github.com/wubeZ/dontrun/blob/main/docs/rules.md) · [Roadmap](https://github.com/wubeZ/dontrun/blob/main/ROADMAP.md) · [Security policy](https://github.com/wubeZ/dontrun/blob/main/SECURITY.md) · [Changelog](https://github.com/wubeZ/dontrun/blob/main/CHANGELOG.md)

![dontrun demo finds two git hooks that pipe a download into bash](https://raw.githubusercontent.com/wubeZ/dontrun/main/docs/demo.gif)

## Why

In December 2026 a job post on Upwork sent a zip of a "take-home assessment". The zip held a git repo with two hooks in `.git/hooks`. `post-checkout` and `pre-commit` both ran `curl ... | bash` against a server that served a payload for macOS, Linux or Windows. `Assessment.md` on `main` was empty, and the brief was on an `assessment` branch, so the first thing a candidate would do is `git checkout assessment`, which runs the hook.

A cloned repo never brings hooks with it, but a zip does. Fake interviews like this one, often called Contagious Interview, also hide code in `postinstall` scripts, VS Code tasks that run when you open the folder, AI agent settings, and obfuscated config files. dontrun looks for all of them.

## Quickstart

```sh
uv tool install dontrun     # or: pipx install dontrun
dontrun demo                # scan a harmless copy of the Upwork repo
dontrun path/to/assessment.zip
```

`dontrun demo` builds the sample in memory and writes nothing to disk. Its hooks point at `203.0.113.1`, an address reserved for documentation that never routes.

## Usage

```sh
dontrun path/to/folder
dontrun path/to/folder --json
dontrun path/to/folder --sarif > dontrun.sarif # for GitHub code scanning
dontrun path/to/folder --no-branches            # skip branches and tags
dontrun path/to/folder --min-severity critical  # hide warnings
dontrun path/to/folder --exclude 'docs/*'       # hide findings by path
dontrun explain                                 # list every rule
dontrun explain content-remote-eval             # what a rule means and how to fix it
```

Exit codes are 0 for nothing found, 1 for warnings, 2 for at least one critical finding, and 3 when dontrun couldn't scan the target. The exit code counts only the findings left after `--min-severity` and `--exclude`.

`--json` output has a `schema_version`, and [docs/schema.json](https://github.com/wubeZ/dontrun/blob/main/docs/schema.json) describes it.

`--sarif` prints SARIF 2.1.0. To see findings as code scanning alerts on GitHub, upload it from a workflow with `security-events: write` permission:

```yaml
- run: uvx dontrun . --sarif > dontrun.sarif || true
- uses: github/codeql-action/upload-sarif@v4
  with:
    sarif_file: dontrun.sarif
```

Code scanning only shows files from the branch it checked out. A finding that's only on other branches keeps its path, and its message names the branches.

Critical means code runs without you choosing to run it, or a file has no honest reason to look the way it does. Warning means code runs on a normal action, such as `npm install`, or that dontrun couldn't look.

### Check your own settings

```sh
dontrun harden
dontrun harden --json
```

`dontrun harden` checks the settings on your machine that block these attacks even when you forget to scan:

- git: a global `core.hooksPath` and `safe.bareRepository`
- VS Code, Cursor, Windsurf and VSCodium: automatic tasks and Workspace Trust
- your shell prompt: whether it runs `git status` when you `cd` into a folder
- npm and Yarn: install scripts
- direnv and mise: trusted paths that cover your home, Downloads or Desktop folder
- Claude Code and Codex: settings that start a project's MCP servers or run commands without asking

For each missing or risky setting it shows what the setting blocks, what it breaks, and the command or line that fixes it. It reads your own config files only, without running git, and changes nothing. It exits with 0 when every setting is in place and 1 when something is missing.

Two defaults are worth knowing about. Cursor 3.34 runs a project's folder-open tasks with no prompt unless you set `task.allowAutomaticTasks` to `"off"` and turn Workspace Trust on. And a shell prompt that shows git status, such as oh-my-zsh's default theme or bash's `__git_ps1` with `GIT_PS1_SHOWDIRTYSTATE`, runs the `core.fsmonitor` command from a folder's `.git/config` as soon as you `cd` into it. powerlevel10k doesn't, because it reads the repo without running git.

## What it checks

Every rule, with why it matters and how to fix it, is in [docs/rules.md](https://github.com/wubeZ/dontrun/blob/main/docs/rules.md).

- Git: hooks shipped in any `.git/hooks` folder (always critical, since a clone never brings them), suspicious hooks in committed hook folders such as `.husky`, `.git/config` keys that git runs as commands, custom `.gitattributes` drivers, and hostile `.gitmodules` paths and URLs.
- Branches and tags: every check also runs on every branch and tag, read from the object store without checking anything out. A finding that's only on a branch names it, since checking that branch out brings the file in.
- Editors: VS Code tasks that run on folder open, settings that point VS Code at a program the project ships, terminal variables such as `NODE_OPTIONS`, dev container commands and home folder mounts, and JetBrains startup tasks and file watchers.
- AI agents: Claude Code hooks and command settings, `enableAllProjectMcpServers`, MCP servers for Claude Code, Cursor, VS Code, Gemini CLI, Roo and Kiro, and Cursor and Gemini hooks.
- JavaScript: install scripts (following `npm run` chains), dependencies that GitHub lists as npm malware (checked offline against a copy that ships with dontrun), git and URL dependencies, `.npmrc` program settings and registries, `yarnPath`, `.pnpmfile.cjs`, and shipped `node_modules`.
- Python: `setup.py`, suspicious `conftest.py`, `.pth` import lines, `sitecustomize.py`, in-tree build backends, hatch, poetry and pdm build hooks, and package indexes other than PyPI.
- Shell and containers: `.envrc` files that run more than direnv's own setup commands, and docker compose files that mount your home folder, credentials, the host's root or the Docker socket, or that use `privileged: true` or `pid: host`.
- File contents: downloads piped into a shell, `eval` of a network response, decoded strings that get executed, base64 that decodes to code, obfuscator output, code pushed off-screen with whitespace, bidirectional control characters, PowerShell download cradles, reverse shells, payloads fetched from blockchain APIs, webhook and paste services, and URLs to raw IP addresses.
- Indicators: domains, addresses, strings, file hashes and staging URL paths from known fake job interview campaigns.
- Fake file types: fonts, images and other binary formats whose bytes don't match their extension, such as a `.woff2` that holds JavaScript.
- Zips: `..` or absolute paths, symlinks that point outside the project, password-protected entries, and zip bombs.

## What it promises

dontrun never runs, extracts or writes anything from the project. It reads `.git` with its own object reader instead of the `git` binary, stops at size and compression limits, and escapes terminal control codes in its output. [SECURITY.md](https://github.com/wubeZ/dontrun/blob/main/SECURITY.md) lists what counts as a security bug.

A clean scan means dontrun found nothing it has a rule for. It doesn't catch a backdoor that only runs when you start the app yourself. Open untrusted projects in a throwaway VM or container anyway.

## Development

```sh
uv sync
uv run pytest
uv run ruff check . && uv run ruff format --check .
uv run pyright
uv run python -m dontrun.rules > docs/rules.md   # after changing a rule
GITHUB_TOKEN=... uv run python scripts/update_malicious_packages.py  # refresh the npm malware list
vhs docs/demo.tape                               # retake the recording
```

## Credit

The indicator list comes from [contagious-interview-shield](https://github.com/aldian/contagious-interview-shield), and the webhook and paste service list from [GuardDog](https://github.com/DataDog/guarddog). The list of malicious npm packages comes from the [GitHub Advisory Database](https://github.com/advisories), licensed under [CC-BY-4.0](https://creativecommons.org/licenses/by/4.0/). See [NOTICE](https://github.com/wubeZ/dontrun/blob/main/NOTICE).

## License

[Apache-2.0](https://github.com/wubeZ/dontrun/blob/main/LICENSE)
