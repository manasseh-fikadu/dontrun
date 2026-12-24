# Changelog

All notable changes to dontrun are listed here. The format follows
[Keep a Changelog 1.1.0](https://keepachangelog.com/en/1.1.0/), and versions
follow [Semantic Versioning 2.0.0](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.3.0] - 2026-12-24

### Added

- `known-malicious-package`: a dependency in package.json, package-lock.json, npm-shrinkwrap.json, yarn.lock or pnpm-lock.yaml that the GitHub Advisory Database lists as npm malware. The list ships with dontrun in `src/dontrun/data/malicious_npm.tsv`, so the scan stays offline, and `scripts/update_malicious_packages.py` rebuilds it. The list fetched on 2026-12-24 has 111,976 package names from 113,542 advisories. Names must match exactly, and where an advisory names only some versions, the version must match too. A scoped package is skipped when the project's `.npmrc`, `.yarnrc` or `.yarnrc.yml` maps its scope to a private registry, or its lockfile downloads it from one, because many listed scoped names are copies of company packages.
- `content-read-exec`: a JavaScript or TypeScript file, or a file with no extension, that reads a file with `readFile` or `readFileSync` and runs code with `eval`, `new Function` or `vm.runIn*`. Critical when the read names a font, image, 3D model or media file, which lures use to hide the payload the loader runs. Otherwise a warning, and only when the code runs within 10 lines after the read.

### Changed

- `content-encoded-payload` no longer reports base64 whose only code word is a URL, unless the URL is a raw IP address, a shady service or a known indicator. It also skips base64 inside a URL, such as a playground link, and base64 that decodes to an HTML or XML document, such as a recorded HTTP response.
- Critical content findings become warnings in test fixture data: an HTML, JSON, YAML or XML file under a folder named `fixtures`, `__fixtures__`, `testdata`, `test-pages`, `vcr_cassettes` or `cassettes`. Saved web pages and recorded HTTP responses hold real scripts that nothing runs. Code files in test folders keep full severity, because test runners run them.
- `content-decode-exec` and `content-bidi` are warnings in a minified bundle, a file of 256 KiB or more whose lines average 500 characters or more. On a one-line bundle the decode call and an unrelated `eval` share the only line. Config files and files under `.vscode/` and `.cursor/` keep full severity.
- `content-decode-exec` is critical when the `eval` or `exec` is within 5 lines of the decode call, not only on the same line, and when the decoded text is a URL and the file calls `axios`, `fetch`, `https.get` or `request`. It warns when they are 6 to 20 lines apart and says nothing when they are further apart, since a decode for data and an unrelated `eval` hundreds of lines away is common. It now checks every decode call, not only the first.
- `content-bidi` is a warning when every override, embedding and isolate on a line is closed on the same line, as in a sanitizer test string. Trojan Source lines leave one open and stay critical.
- `content-remote-eval` no longer matches `eval(document.body...)`, which runs the page's own DOM. Running `req.body` or `request.body` is a warning that says the code comes from an HTTP request.
- `content-powershell-cradle` is a warning for the official Chocolatey installer command, which downloads `https://chocolatey.org/install.ps1` or `https://community.chocolatey.org/install.ps1`. Any other URL, and any `-EncodedCommand`, stays critical.
- `pth-import` is a warning for a `.pth` file in a committed virtualenv, a `venv`, `.venv`, `.tox` or `.nox` folder or one with a `pyvenv.cfg`, unless the line runs a command, fetches or decodes something. Python only runs it when someone uses that virtualenv. The `__import__` calls in setuptools' namespace-package lines don't count.
- `content-shady-link` skips links on comment lines and checks every link in a file, not only the first. Each domain is reported once per project, and the message counts the other files that link to it.
- `content-download-exec` skips comment lines, `.html` and `.htm` files, files under `.github/`, and `action.yml` files. Workflows and actions run on CI runners, not on the machine of someone who clones or opens the project. A risky download later in a file is no longer hidden by a plain one before it.
- `content-raw-ip-url` skips public DNS resolvers (`1.1.1.1`, `1.0.0.1`, `8.8.8.8`, `8.8.4.4`, `9.9.9.9`, `149.112.112.112`, `208.67.222.222`, `208.67.220.220`) and the placeholders `1.2.3.4` and `93.184.216.34`.
- `content-hidden-code` warns only when the text after the gap looks like code: it has a code word, `(` or `=`, and doesn't start with a comment marker. A line indented within 40 characters of the line above is part of an indented block and doesn't warn. Every gap in the file is checked, so a harmless one no longer hides a critical one later.
- `known-malicious-package` skips local dependencies, which never come from the npm registry: `file:`, `link:`, `workspace:` and `portal:` specs in package.json, lockfile entries with `"link": true` or a relative `resolved`, and yarn entries resolved through those protocols. It skips Unity package manifests (a package.json with a top-level `unity` field), whose dependencies come from Unity's registry. In a folder that an install at the project root doesn't reach, the finding is a warning that names the folder, except under folders such as `backend` or `client`.
- Install hooks that a project install doesn't reach are warnings, not critical: `npm-install-script` in a package.json outside the root, its workspace globs (npm, yarn and pnpm) and its `file:` and `link:` dependencies, and `setup-py`, `hatch-build-hook`, `pdm-build-hook`, `poetry-build-script` and `pyproject-local-backend` outside the project root. Files under a `backend`, `frontend`, `server`, `client`, `api`, `web` or `app` folder stay critical, because fake assessments tell the candidate to install there. A zip's wrapper folder and the folder of a nested `.git` count as project roots.
- `setup-py`: a `cmdclass` made only of known builders, such as torch's `BuildExtension` or setuptools' `build_ext`, is a warning. `import subprocess` alone no longer makes a `setup.py` or `conftest.py` critical. A call still does, including a bare `run(...)` or `system(...)` after `from subprocess import run`, `from os import *` or an alias.
- `node-modules-shipped` is reported once per project, at the first `node_modules` folder, with the number of folders. It was one finding per folder, which meant hundreds for projects whose test fixtures hold `node_modules` folders.
- `direnv-envrc` accepts `eval "$(devenv direnvrc)"`, and merges warnings for `.envrc` files in subfolders into one per project.
- `mcp-server` skips MCP config in a subfolder that holds a `.claude-plugin/` or `.codex-plugin/` bundle, and in test folders. Config at the project root is always reported.
- `gitattributes-driver` treats `merge=ours` as known, and reports other drivers only when a file in the project defines them, such as a setup script that runs `git config diff.sql.textconv ...`.
- `npm-install-script` and `npm-remote-dependency` skip warnings in a test-folder package.json that no workspace includes. A script that would be critical at the root still shows, as a warning.
- `vscode-task-folder-open` now reports the line of the task's command, or of its osx, linux or windows command, instead of its label. When the command is a bare program such as `node` and an arg looks like a payload, it reports that arg's line. A folder-open task that only has `dependsOn` reports the command of the task it runs.
- `fake-file-type` no longer reports a real image saved under another image extension, such as a JPEG named `.png` or a PNG named `.ico`, or a text file under 64 bytes with no code words. A font file must still hold a font.
- `fake-file-type` is now critical when a fake font or image holds only hex or base64 text that decodes to code. Before, such a file got a warning, because the encoded text has no code words of its own.
- `fake-file-type` now also checks `.glb`, `.wasm`, `.mp3`, `.mp4`, `.webp` and `.svg` files. An MP4 must start with a well-formed box, and an SVG must start with a tag after any byte order mark and whitespace. Files under 64 bytes with no code words are skipped whether they hold text or binary.

## [0.2.0] - 2026-12-23

### Added

- `direnv-envrc`: an `.envrc` that runs more than direnv's own setup commands. Critical when it downloads, decodes, pipes into a shell or opens a raw socket.
- `compose-home-mount`: a docker compose volume from your home folder, a credential folder such as `~/.ssh` or `~/.aws`, or the host's root.
- `compose-host-access`: the Docker socket, `privileged: true` or `pid: host` in a compose file.
- `install-scripts-enabled`: a project `.npmrc`, `.yarnrc.yml`, `.yarnrc` or `pnpm-workspace.yaml` that turns install scripts back on, overriding the same setting in your own config.
- `--sarif` prints SARIF 2.1.0 for GitHub code scanning, on scans and on `dontrun demo`. Every rule is listed with its text and a `security-severity`, and the output is tested against the OASIS schema.
- `dontrun harden`: checks your own git, editor, shell prompt, npm, Yarn, direnv, mise, Claude Code and Codex settings that block these attacks, and shows the fix for each missing one. It reads config files only and changes nothing.

### Changed

- `git-config-command` now says that a shell prompt showing git status runs `core.fsmonitor` as soon as you `cd` into the folder.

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

[Unreleased]: https://github.com/wubeZ/dontrun/compare/v0.3.0...HEAD
[0.3.0]: https://github.com/wubeZ/dontrun/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/wubeZ/dontrun/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/wubeZ/dontrun/releases/tag/v0.1.0
