# Rules

Every finding dontrun reports has one of these rule ids. `dontrun explain <rule-id>` prints the same text in a terminal.

Critical means code runs without you choosing to run it, or the file has no honest reason to look the way it does. Warning means code runs on a normal action, such as an install, or that dontrun couldn't look.

This file is generated from `src/dontrun/rules.py`. Don't edit it by hand.

## Git

### `git-hook`

A hook shipped in .git/hooks. Severity: critical.

Git runs hooks on its own during normal commands such as checkout and commit. A clone never copies hooks, so a hook inside a zip or a copied folder was put there on purpose. This is how the Upwork sample attacked: a post-checkout hook that downloaded a script and piped it into bash.

What to do: Don't run git in the folder. Delete the file from .git/hooks, or delete .git and clone the project from its real source.

### `git-hook-unknown`

A file in .git/hooks that git doesn't run by name. Severity: warning.

Git only runs hooks with known names, but another hook or script can call this one.

What to do: Read it, and delete it unless you know why it's there.

### `git-hook-committed`

A suspicious hook in a committed hook folder. Severity: critical.

Projects commit hook folders for tools like husky, and core.hooksPath or an install script turns them into git hooks. This one fetches, decodes or spawns something.

What to do: Read the hook before you run npm install or any git command in the project.

### `git-config-command`

A .git/config key that git runs as a command. Severity: critical or warning.

Git trusts a repo's own config. Keys such as core.fsmonitor, core.pager, core.sshCommand and filter drivers run their value as a program during git status, git log, checkout and fetch. A shell prompt that shows git status, such as oh-my-zsh's default theme, runs core.fsmonitor as soon as you cd into the folder.

What to do: Remove the key from .git/config before running git or entering the folder, or delete .git.

### `git-config-shell-alias`

A git alias that runs a shell command. Severity: warning.

An alias starting with `!` runs its text in a shell when you type that alias.

What to do: Remove the alias, or read it before using it.

### `git-config-include`

A git config that includes another file. Severity: warning.

Included files can set the same command keys, and dontrun doesn't follow includes yet.

What to do: Read the included file, or remove the include.

### `git-config-unparsable`

A .git/config dontrun can't parse. Severity: warning.

Git refuses a config it can't parse too, so nothing in it runs, but it may be crafted to confuse scanners.

What to do: Look at the file before you fix it so git can read it.

### `git-config-suspicious-line`

A line that looks like a command setting in an unparsable config. Severity: warning.

dontrun found this line by text match because the config didn't parse.

What to do: Read the line.

### `gitattributes-driver`

A .gitattributes line that assigns files to a custom driver. Severity: warning.

Filter, diff and merge drivers are commands. Git runs one on checkout, diff or merge if any config defines it. Reported only when a file in the project, such as a setup script or a shipped .git/config, defines the driver. lfs, the built-in diff drivers and merge=ours aren't reported.

What to do: Check that no config defines the driver, or remove the line.

### `gitmodules`

A hostile .gitmodules entry. Severity: critical or warning.

Submodule paths into .git, URLs starting with `-` and command transports were used in past git vulnerabilities to run code on clone.

What to do: Don't run git submodule commands. Remove the entry.

### `git-tree-unsafe-path`

A commit holding a path git refuses to check out. Severity: critical.

Paths like `.GIT`, `git~1` and `..` let old git versions write hooks into .git or files outside the project. They have no honest use.

What to do: Don't check out the branch. Use an up-to-date git if you must touch the repo.

### `git-ref-unreadable`

A branch or tag dontrun couldn't read. Severity: warning.

The objects are missing, corrupt or over a size limit, so that branch wasn't scanned.

What to do: Treat the branch as unscanned. Raise --max-file-size if the objects are just big.

### `git-too-many-refs`

More branches and tags than dontrun scans. Severity: warning.

Only the first 200 refs were scanned.

What to do: Treat the rest as unscanned.

### `git-budget-exhausted`

Branch scanning stopped at the total size limit. Severity: warning.

Unpacking git objects reached --max-total-size, so later branches weren't scanned or were scanned in part.

What to do: Raise --max-total-size, or treat the remaining branches as unscanned.

### `git-tree-too-deep`

A folder nested too deep in a commit. Severity: warning.

Folders more than 100 levels deep weren't scanned.

What to do: Treat that folder as unscanned.

### `git-tree-too-many-entries`

A commit with more files than the entry limit. Severity: warning.

Files past --max-entries weren't scanned.

What to do: Raise --max-entries, or treat the rest as unscanned.

## Editors

### `vscode-task-folder-open`

A VS Code task that runs when the folder opens. Severity: critical.

`runOptions.runOn: folderOpen` runs the task as soon as you trust the workspace. Contagious Interview lures use this to run a payload the moment you open the project.

What to do: Open the folder in Restricted Mode, or delete .vscode/tasks.json first.

### `vscode-exec-setting`

A VS Code setting that points at a program the project ships. Severity: critical.

Settings such as python.defaultInterpreterPath and terminal profiles make VS Code or an extension run that program when the folder opens.

What to do: Delete the setting or .vscode/settings.json before opening the folder.

### `vscode-terminal-env`

A VS Code terminal variable that loads code. Severity: critical.

Variables like NODE_OPTIONS and PYTHONSTARTUP load code into every program you run in VS Code's terminal.

What to do: Remove the variable from .vscode/settings.json.

### `devcontainer-command`

A dev container lifecycle command. Severity: critical or warning.

initializeCommand runs on your own machine before the container starts. The other commands run inside the container, which sees the project and any forwarded credentials.

What to do: Read the command before you reopen the folder in a container.

### `devcontainer-home-mount`

A dev container that mounts your home folder. Severity: critical.

Code in the container can then read your SSH keys, cloud credentials and browser data.

What to do: Remove the mount.

### `jetbrains-autorun`

A JetBrains startup task or file watcher. Severity: critical.

Startup tasks run when the project opens, and file watchers run a command whenever a matching file changes.

What to do: Delete the .idea file, or open the project as untrusted.

## AI agents

### `claude-hook`

A Claude Code hook in project settings. Severity: critical.

Claude Code runs hooks on events such as SessionStart without asking.

What to do: Delete the hook from .claude/settings.json before starting Claude Code there.

### `claude-command-setting`

A Claude Code setting that runs a command. Severity: critical.

Settings such as statusLine and apiKeyHelper run their command on their own.

What to do: Remove the setting.

### `claude-auto-mcp`

Claude Code set to start every project MCP server without asking. Severity: critical.

enableAllProjectMcpServers skips the approval prompt for the servers in .mcp.json.

What to do: Remove the setting.

### `claude-allow-all-bash`

Claude Code allowed to run any shell command. Severity: warning.

Instructions planted in the project can then run code without a prompt.

What to do: Remove the Bash rule from permissions.allow.

### `claude-plugins`

Claude Code plugins enabled by the project. Severity: warning.

Plugins can carry hooks and MCP servers.

What to do: Check where the plugins come from, or remove the setting.

### `mcp-server`

A local MCP server in project config. Severity: warning.

An agent starts it as a program once you approve it, and on every session after that. Config in a subfolder that holds a .claude-plugin or .codex-plugin bundle, or in a test folder, isn't reported, since agents load it only from that folder.

What to do: Read the command before you approve the server.

### `agent-hook`

An AI agent hook in project config. Severity: critical.

Cursor and Gemini CLI run project hooks on agent events without asking.

What to do: Delete the hook before starting the agent there.

## JavaScript

### `npm-install-script`

A script npm runs on npm install. Severity: critical or warning.

preinstall, install and postinstall run as soon as you install dependencies, and are the most common npm malware trick. prepare usually just builds the package, so it's a warning unless it looks suspicious. A package.json that an install at the project root doesn't run (not the root, a workspace, a file: dependency or a folder such as backend or client) is a warning. In such a file under a test folder, only scripts that would be critical at the root show.

What to do: Install with `npm install --ignore-scripts`, or read the script first.

### `npm-remote-dependency`

A dependency from a git repo or URL. Severity: warning.

It skips the registry, and npm runs its install scripts. Not reported in a test folder that no workspace includes.

What to do: Check where it points.

### `npmrc-exec`

An .npmrc setting that names a program. Severity: critical.

script-shell, node-options and git make npm run that program for every script or install.

What to do: Remove the line from .npmrc.

### `npmrc-registry`

A registry other than npmjs.org. Severity: warning.

Packages come from a server the project chose, which can serve anything.

What to do: Check the registry, or remove the line.

### `yarn-path`

yarnPath points at a committed file. Severity: critical or warning.

Every yarn command runs that JavaScript file instead of yarn. Yarn 2+ projects commit their release on purpose, so the standard path is a warning.

What to do: Check the file is a real yarn release.

### `yarn-plugin`

Yarn plugins or injected files. Severity: warning.

Yarn loads them on every command.

What to do: Read the plugins.

### `install-scripts-enabled`

A project setting that turns install scripts back on. Severity: warning.

ignore-scripts=false in .npmrc, enableScripts: true in .yarnrc.yml, or pnpm's dangerouslyAllowAllBuilds overrides the same setting in your own config, so install scripts run even after you turned them off.

What to do: Remove the line, and read the install scripts in package.json before installing.

### `pnpmfile`

A .pnpmfile.cjs. Severity: critical.

pnpm loads it and runs its hooks on every install.

What to do: Read it, or install with `--ignore-pnpmfile`.

### `known-malicious-package`

A dependency the GitHub Advisory Database lists as npm malware. Severity: critical or warning.

The project itself can look harmless while a server file or a build config imports a package whose only purpose is to run the attacker's code. dontrun checks package.json, package-lock.json, npm-shrinkwrap.json, yarn.lock and pnpm-lock.yaml against a copy of GitHub's npm malware advisories that ships with dontrun, so the scan stays offline. Names must match exactly. When an advisory names only some versions, a lockfile must hold one of them, or package.json must pin one exactly; a range such as ^1.0.0 isn't reported, because the lockfile decides what npm installs. Many listed scoped names are copies of a company's private packages, so a scoped package is skipped when the project serves its scope from another registry: a .npmrc, .yarnrc or .yarnrc.yml in the project maps the scope to a host other than registry.npmjs.org, or the lockfile downloads it from one. npmrc-registry still reports that registry. Local dependencies (file:, link:, workspace: and portal: specs, and lockfile entries that resolve to a path) and Unity package manifests, which have a top-level unity field, are skipped. In a folder that an install at the project root doesn't reach, the finding is a warning, except under folders such as backend or client. The copy is as old as your dontrun release, so newer malware isn't on it. Advisory data: GitHub Advisory Database, CC-BY-4.0.

What to do: Don't install the project's dependencies or run any of its scripts. Look up the advisory id on github.com/advisories, remove the package, and treat a machine that already installed it as compromised. If the package is your company's own, map its scope to your private registry in the project's .npmrc.

### `node-modules-shipped`

Installed packages shipped with the project. Severity: warning.

dontrun doesn't scan node_modules, and npm start or npm test would run the shipped copies as they are. Reported once per project, with the number of folders.

What to do: Delete node_modules and install fresh.

## Python

### `setup-py`

A setup.py. Severity: critical or warning.

pip install runs setup.py as Python. It's critical when it runs commands, fetches or decodes code, or replaces install commands with its own code. A cmdclass made only of known builders such as torch's BuildExtension is a warning. Outside the project root and folders such as backend or server, pip runs it only when someone installs in that folder, so it's a warning.

What to do: Read it before installing.

### `conftest`

A suspicious conftest.py. Severity: critical.

pytest imports conftest.py before any test runs.

What to do: Read it before running pytest.

### `pth-import`

An import line in a .pth file. Severity: critical or warning.

Python runs import lines in .pth files in site-packages at every interpreter start. In a virtualenv committed to the project, it's a warning unless the line runs a command, fetches or decodes something, since the file only runs when someone uses that virtualenv.

What to do: Delete the file, or the virtual environment it's in.

### `python-startup-module`

A sitecustomize.py or usercustomize.py. Severity: critical or warning.

Python imports it at every interpreter start when it's on the path.

What to do: Delete it unless you know why it's there.

### `pyproject-local-backend`

A build backend inside the project. Severity: critical or warning.

backend-path makes pip install run project code to build it. A warning outside the project root and folders such as backend or server.

What to do: Read the backend before installing.

### `pyproject-unknown-backend`

A build backend dontrun doesn't know. Severity: warning.

pip install downloads and runs it.

What to do: Check the backend's package.

### `pyproject-build-requires-url`

A build dependency fetched from a URL. Severity: warning.

pip install fetches and runs it from outside the index.

What to do: Check the URL.

### `hatch-build-hook`

A hatch build hook. Severity: critical or warning.

hatch runs build hooks, such as hatch_build.py, on pip install. A warning outside the project root and folders such as backend or server.

What to do: Read the hook before installing.

### `poetry-build-script`

A poetry build script. Severity: critical or warning.

poetry runs it on install and build. A warning outside the project root and folders such as backend or server.

What to do: Read the script before installing.

### `pdm-build-hook`

A pdm_build.py. Severity: critical or warning.

pdm runs its hooks on pip install. A warning outside the project root and folders such as backend or server.

What to do: Read it before installing.

### `python-custom-index`

A package index other than PyPI. Severity: critical or warning.

Packages come from a server the project chose. Plain HTTP or a raw IP address is critical.

What to do: Check the index, or remove the option.

### `pip-trusted-host`

pip told to skip HTTPS checks for a host. Severity: warning.

Anyone on the network path can swap the packages.

What to do: Remove --trusted-host.

### `pip-source-requirement`

A requirement installed from source. Severity: critical or warning.

Installing from a repo, URL or path runs its build code.

What to do: Check where it points.

## Shell and containers

### `direnv-envrc`

An .envrc that runs more than direnv's own setup commands. Severity: critical or warning.

direnv runs .envrc as shell code every time you cd into the folder. It asks once with `direnv allow`, and after that the file runs with no prompt. Critical when the file fetches, decodes or spawns something. A file that only uses direnv commands such as `use flake`, `layout python` or `dotenv` and sets plain variables isn't reported. Warnings for .envrc files in subfolders are merged into one per project.

What to do: Read the file before you run `direnv allow`, or run `direnv deny` in the folder.

### `compose-home-mount`

A compose file that mounts your home folder, credentials or the host's root. Severity: critical.

`docker compose up` then gives code in the container your SSH keys, cloud credentials and browser data, or the whole disk.

What to do: Remove the volume before you run docker compose.

### `compose-host-access`

A compose service with control over the host. Severity: warning.

The Docker socket, `privileged: true` and `pid: host` each let code in the container take over the machine that runs it. Tools such as reverse proxies use the socket for real, so this is a warning.

What to do: Check that the service needs it. Remove it from anything that only builds or tests.

## Content

### `content-download-exec`

A download piped into a shell or interpreter. Severity: critical or warning.

Piping curl or wget into a shell runs whatever the server sends, and the server can send you something else than it sends a reviewer. It's critical when the URL is plain HTTP, a raw IP address, a shady service or a known indicator, and a warning otherwise, since installers do this legitimately. Comment lines, HTML pages, files under `.github/` and `action.yml` files are skipped. A comment or a page doesn't run, and workflows run on CI runners, not on your machine. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.

What to do: Read what the URL serves without running it, or remove the line.

### `content-remote-eval`

Code that runs what it fetched. Severity: critical or warning.

eval, new Function or exec applied to an HTTP response runs code the server picks. Contagious Interview lures fetch from a fake API, often in an error handler. Running `req.body` or `request.body` is a warning, since a dev server that runs code a client posts only does so once someone starts it. `document.body` is the page's own DOM and doesn't count. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.

What to do: Don't run the project.

### `content-decode-exec`

Decoded text passed to eval or exec. Severity: critical or warning.

Decoding base64 and then running it hides the code from a reader. Critical when the eval or exec is within 5 lines of the decode call, or when the decoded text is a URL and the file fetches something. A warning when they are 6 to 20 lines apart. Further apart they're usually unrelated, so dontrun doesn't report them. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`. It's a warning in a minified bundle, which dontrun takes to be a file of 256 KiB or more whose lines average 500 characters or more.

What to do: Decode the string by hand and read it.

### `content-read-exec`

A file that reads a file and runs code. Severity: critical or warning.

Lures keep the payload in a file named like a font, image or 3D model, then a small loader reads it with readFileSync and runs it with eval, new Function or vm.runIn. Checked in JavaScript and TypeScript files and files with no extension. Critical when the read names such an asset. Otherwise a warning, only when the code runs within 10 lines after the read.

What to do: Open the file it reads as text and read it.

### `content-encoded-payload`

A long base64 string that decodes to code. Severity: critical or warning.

Hiding code in base64 has no honest use in a source file. A URL alone doesn't count as code unless it's a raw IP address, a shady service or a known indicator, since JSON and JWTs carry URLs all the time. Base64 inside a URL and base64 of an HTML or XML document are skipped. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.

What to do: Decode it and read it.

### `content-js-obfuscation`

Obfuscated JavaScript. Severity: critical or warning.

`_0x1a2b`-style names come from obfuscation tools. BeaverTail, the Contagious Interview stealer, ships this way. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.

What to do: Don't run the file. Minified libraries don't look like this.

### `content-hidden-code`

Code pushed off-screen with whitespace. Severity: critical or warning.

Hundreds of spaces before code on one line hide it past the edge of an editor or a GitHub diff. Critical when the hidden text fetches, decodes or runs something. A warning when it looks like other code. A trailing comment aligned far to the right, a word without code around it, and a line in a block indented about as deep are skipped. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.

What to do: Scroll the line, or search the file for long runs of spaces.

### `content-bidi`

Bidirectional control characters in code. Severity: critical or warning.

These make code display differently from how it runs (Trojan Source, CVE-2021-42574). Trojan Source lines leave an override or isolate open to the end of the line. When every one on a line is closed on that line, as in a test string, it's a warning. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`. It's a warning in a minified bundle, which dontrun takes to be a file of 256 KiB or more whose lines average 500 characters or more.

What to do: Remove the characters and reread the line.

### `content-powershell-cradle`

An encoded PowerShell command or download cradle. Severity: critical or warning.

An -EncodedCommand argument, or IEX on a WebClient download, runs hidden or downloaded code. The official Chocolatey installer command, which downloads chocolatey.org/install.ps1, is a warning. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.

What to do: Decode it and read it.

### `content-reverse-shell`

A reverse shell. Severity: critical or warning.

It hands a remote machine a shell on yours. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.

What to do: Don't run the project.

### `content-blockchain-dead-drop`

Code that reads a blockchain transaction and runs it. Severity: critical or warning.

Some Contagious Interview loaders read their next stage from a TRON or BSC transaction, so there's no server to take down. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.

What to do: Don't run the project.

### `content-shady-link`

A URL shortener, tunnel, paste site or webhook service. Severity: warning.

Malware uses these to fetch payloads and send stolen data. List from GuardDog. Links in comment lines are skipped, and each domain is reported once per project with a count of the other files that link to it.

What to do: Check what the link is for.

### `content-raw-ip-url`

A URL with a public IP address. Severity: warning.

Real services use names. Malware staging servers often don't. Private and loopback addresses, public DNS resolvers such as 1.1.1.1 and 8.8.8.8, and the placeholders 1.2.3.4 and 93.184.216.34 are skipped.

What to do: Check what the address serves.

### `fake-file-type`

A font, image or other asset whose bytes don't match its extension. Severity: critical or warning.

Lures hide JavaScript in files named like fonts, images or 3D models, then load them with eval or require. Checked for fonts, images, PDF, glTF models (.glb), WebAssembly, MP3, MP4 and SVG. Critical when the file is text that looks like code, or hex or base64 text that decodes to code. A real image saved under another image extension, such as a JPEG named .png, isn't reported, and neither is a text file under 64 bytes with no code in it.

What to do: Open it as text. A real font or image starts with its format's signature.

## Indicators

### `ioc-indicator`

A known malicious domain, address or payload host. Severity: critical.

From published Contagious Interview reports, collected by contagious-interview-shield, plus the server from the Upwork sample.

What to do: Don't run the project. Report it to the platform that sent it.

### `ioc-staging-path`

A URL shaped like a Contagious Interview staging path. Severity: critical.

These campaigns serve each payload at a numbered path with m, l or w for macOS, Linux and Windows, such as /files/425/425m and /302/302w.

What to do: Don't run the project.

### `ioc-file-hash`

A file matching a known malware sample. Severity: critical.

Its SHA-256 is in a published Contagious Interview report.

What to do: Delete it.

## Archives

### `zip-unsafe-path`

A zip entry that escapes the extraction folder. Severity: critical.

Some unzip tools write `..` or absolute paths outside the project, for example over ~/.bashrc.

What to do: Don't extract the zip.

### `symlink-escape`

A zip symlink that points outside the project. Severity: critical.

Some unzip tools write later entries through it, outside the project.

What to do: Don't extract the zip.

### `zip-encrypted`

A password-protected zip entry. Severity: warning.

dontrun can't read it. Password-protected archives are a common way to slip past scanners.

What to do: Ask why it's encrypted.

### `zip-bomb`

A zip entry that unpacks far past its size. Severity: warning.

It was skipped to protect your disk and memory.

What to do: Don't extract the zip.

### `zip-too-many-entries`

A zip with more entries than the limit. Severity: warning.

Entries past --max-entries weren't scanned.

What to do: Raise --max-entries, or treat the rest as unscanned.

### `zip-too-large`

A zip that unpacks past the total size limit. Severity: warning.

Entries past --max-total-size weren't scanned.

What to do: Raise --max-total-size, or treat the rest as unscanned.

### `zip-duplicate-entry`

A zip that holds one path twice. Severity: warning.

Unzip tools differ in which copy they keep, so a scanner and an unzip tool can see different files.

What to do: Don't extract the zip.

### `file-too-large`

A file over the size limit. Severity: warning.

It wasn't scanned.

What to do: Raise --max-file-size, or treat the file as unscanned.

### `unreadable`

A file dontrun couldn't read. Severity: warning.

It wasn't scanned.

What to do: Treat the file as unscanned.
