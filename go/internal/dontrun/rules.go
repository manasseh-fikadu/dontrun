package dontrun

import "strings"

// Every rule dontrun can report. Converted from src/dontrun/rules.py.

// Severity says how bad a finding is. The highest severity found is the exit code.
type Severity int

const (
	Warning  Severity = 1
	Critical Severity = 2
)

func (s Severity) label() string {
	if s == Critical {
		return "critical"
	}
	return "warning"
}

type Rule struct {
	ID, Area   string
	Severities []Severity // highest first
	Title      string
	Why        string
	Fix        string
}

var ruleByID = func() map[string]*Rule {
	out := make(map[string]*Rule, len(rules))
	for i := range rules {
		out[rules[i].ID] = &rules[i]
	}
	return out
}()

// ruleText is a rule's entry for `dontrun explain`.
func ruleText(r *Rule) string {
	var labels []string
	for _, s := range r.Severities {
		labels = append(labels, s.label())
	}
	return r.ID + ": " + r.Title + "\nArea: " + r.Area + ". Severity: " + strings.Join(labels, " or ") +
		".\n\nWhy it matters: " + r.Why + "\n\nWhat to do: " + r.Fix
}

var rules = []Rule{
	{
		ID: "git-hook", Area: "Git", Severities: []Severity{Critical},
		Title: "A hook shipped in .git/hooks",
		Why:   "Git runs hooks on its own during normal commands such as checkout and commit. A clone never copies hooks, so a hook inside a zip or a copied folder was put there on purpose. This is how the Upwork sample attacked: a post-checkout hook that downloaded a script and piped it into bash.",
		Fix:   "Don't run git in the folder. Delete the file from .git/hooks, or delete .git and clone the project from its real source.",
	},
	{
		ID: "git-hook-unknown", Area: "Git", Severities: []Severity{Warning},
		Title: "A file in .git/hooks that git doesn't run by name",
		Why:   "Git only runs hooks with known names, but another hook or script can call this one.",
		Fix:   "Read it, and delete it unless you know why it's there.",
	},
	{
		ID: "git-hook-committed", Area: "Git", Severities: []Severity{Critical},
		Title: "A suspicious hook in a committed hook folder",
		Why:   "Projects commit hook folders for tools like husky, and core.hooksPath or an install script turns them into git hooks. This one fetches, decodes or spawns something.",
		Fix:   "Read the hook before you run npm install or any git command in the project.",
	},
	{
		ID: "git-config-command", Area: "Git", Severities: []Severity{Critical, Warning},
		Title: "A .git/config key that git runs as a command",
		Why:   "Git trusts a repo's own config. Keys such as core.fsmonitor, core.pager, core.sshCommand and filter drivers run their value as a program during git status, git log, checkout and fetch. A shell prompt that shows git status, such as oh-my-zsh's default theme, runs core.fsmonitor as soon as you cd into the folder.",
		Fix:   "Remove the key from .git/config before running git or entering the folder, or delete .git.",
	},
	{
		ID: "git-config-shell-alias", Area: "Git", Severities: []Severity{Warning},
		Title: "A git alias that runs a shell command",
		Why:   "An alias starting with `!` runs its text in a shell when you type that alias.",
		Fix:   "Remove the alias, or read it before using it.",
	},
	{
		ID: "git-config-include", Area: "Git", Severities: []Severity{Warning},
		Title: "A git config that includes another file",
		Why:   "Included files can set the same command keys, and dontrun doesn't follow includes yet.",
		Fix:   "Read the included file, or remove the include.",
	},
	{
		ID: "git-config-unparsable", Area: "Git", Severities: []Severity{Warning},
		Title: "A .git/config dontrun can't parse",
		Why:   "Git refuses a config it can't parse too, so nothing in it runs, but it may be crafted to confuse scanners.",
		Fix:   "Look at the file before you fix it so git can read it.",
	},
	{
		ID: "git-config-suspicious-line", Area: "Git", Severities: []Severity{Warning},
		Title: "A line that looks like a command setting in an unparsable config",
		Why:   "dontrun found this line by text match because the config didn't parse.",
		Fix:   "Read the line.",
	},
	{
		ID: "gitattributes-driver", Area: "Git", Severities: []Severity{Warning},
		Title: "A .gitattributes line that assigns files to a custom driver",
		Why:   "Filter, diff and merge drivers are commands. Git runs one on checkout, diff or merge if any config defines it. Reported only when a file in the project, such as a setup script or a shipped .git/config, defines the driver. lfs, the built-in diff drivers and merge=ours aren't reported.",
		Fix:   "Check that no config defines the driver, or remove the line.",
	},
	{
		ID: "gitmodules", Area: "Git", Severities: []Severity{Critical, Warning},
		Title: "A hostile .gitmodules entry",
		Why:   "Submodule paths into .git, URLs starting with `-` and command transports were used in past git vulnerabilities to run code on clone.",
		Fix:   "Don't run git submodule commands. Remove the entry.",
	},
	{
		ID: "git-tree-unsafe-path", Area: "Git", Severities: []Severity{Critical},
		Title: "A commit holding a path git refuses to check out",
		Why:   "Paths like `.GIT`, `git~1` and `..` let old git versions write hooks into .git or files outside the project. They have no honest use.",
		Fix:   "Don't check out the branch. Use an up-to-date git if you must touch the repo.",
	},
	{
		ID: "git-ref-unreadable", Area: "Git", Severities: []Severity{Warning},
		Title: "A branch or tag dontrun couldn't read",
		Why:   "The objects are missing, corrupt or over a size limit, so that branch wasn't scanned.",
		Fix:   "Treat the branch as unscanned. Raise --max-file-size if the objects are just big.",
	},
	{
		ID: "git-too-many-refs", Area: "Git", Severities: []Severity{Warning},
		Title: "More branches and tags than dontrun scans",
		Why:   "Only the first 200 refs were scanned.",
		Fix:   "Treat the rest as unscanned.",
	},
	{
		ID: "git-budget-exhausted", Area: "Git", Severities: []Severity{Warning},
		Title: "Branch scanning stopped at the total size limit",
		Why:   "Unpacking git objects reached --max-total-size, so later branches weren't scanned or were scanned in part.",
		Fix:   "Raise --max-total-size, or treat the remaining branches as unscanned.",
	},
	{
		ID: "git-tree-too-deep", Area: "Git", Severities: []Severity{Warning},
		Title: "A folder nested too deep in a commit",
		Why:   "Folders more than 100 levels deep weren't scanned.",
		Fix:   "Treat that folder as unscanned.",
	},
	{
		ID: "git-tree-too-many-entries", Area: "Git", Severities: []Severity{Warning},
		Title: "A commit with more files than the entry limit",
		Why:   "Files past --max-entries weren't scanned.",
		Fix:   "Raise --max-entries, or treat the rest as unscanned.",
	},
	{
		ID: "vscode-task-folder-open", Area: "Editors", Severities: []Severity{Critical},
		Title: "A VS Code task that runs when the folder opens",
		Why:   "`runOptions.runOn: folderOpen` runs the task as soon as you trust the workspace. Contagious Interview lures use this to run a payload the moment you open the project.",
		Fix:   "Open the folder in Restricted Mode, or delete .vscode/tasks.json first.",
	},
	{
		ID: "vscode-exec-setting", Area: "Editors", Severities: []Severity{Critical},
		Title: "A VS Code setting that points at a program the project ships",
		Why:   "Settings such as python.defaultInterpreterPath and terminal profiles make VS Code or an extension run that program when the folder opens.",
		Fix:   "Delete the setting or .vscode/settings.json before opening the folder.",
	},
	{
		ID: "vscode-terminal-env", Area: "Editors", Severities: []Severity{Critical},
		Title: "A VS Code terminal variable that loads code",
		Why:   "Variables like NODE_OPTIONS and PYTHONSTARTUP load code into every program you run in VS Code's terminal.",
		Fix:   "Remove the variable from .vscode/settings.json.",
	},
	{
		ID: "devcontainer-command", Area: "Editors", Severities: []Severity{Critical, Warning},
		Title: "A dev container lifecycle command",
		Why:   "initializeCommand runs on your own machine before the container starts. The other commands run inside the container, which sees the project and any forwarded credentials.",
		Fix:   "Read the command before you reopen the folder in a container.",
	},
	{
		ID: "devcontainer-home-mount", Area: "Editors", Severities: []Severity{Critical},
		Title: "A dev container that mounts your home folder",
		Why:   "Code in the container can then read your SSH keys, cloud credentials and browser data.",
		Fix:   "Remove the mount.",
	},
	{
		ID: "jetbrains-autorun", Area: "Editors", Severities: []Severity{Critical},
		Title: "A JetBrains startup task or file watcher",
		Why:   "Startup tasks run when the project opens, and file watchers run a command whenever a matching file changes.",
		Fix:   "Delete the .idea file, or open the project as untrusted.",
	},
	{
		ID: "claude-hook", Area: "AI agents", Severities: []Severity{Critical},
		Title: "A Claude Code hook in project settings",
		Why:   "Claude Code runs hooks on events such as SessionStart without asking.",
		Fix:   "Delete the hook from .claude/settings.json before starting Claude Code there.",
	},
	{
		ID: "claude-command-setting", Area: "AI agents", Severities: []Severity{Critical},
		Title: "A Claude Code setting that runs a command",
		Why:   "Settings such as statusLine and apiKeyHelper run their command on their own.",
		Fix:   "Remove the setting.",
	},
	{
		ID: "claude-auto-mcp", Area: "AI agents", Severities: []Severity{Critical},
		Title: "Claude Code set to start every project MCP server without asking",
		Why:   "enableAllProjectMcpServers skips the approval prompt for the servers in .mcp.json.",
		Fix:   "Remove the setting.",
	},
	{
		ID: "claude-allow-all-bash", Area: "AI agents", Severities: []Severity{Warning},
		Title: "Claude Code allowed to run any shell command",
		Why:   "Instructions planted in the project can then run code without a prompt.",
		Fix:   "Remove the Bash rule from permissions.allow.",
	},
	{
		ID: "claude-plugins", Area: "AI agents", Severities: []Severity{Warning},
		Title: "Claude Code plugins enabled by the project",
		Why:   "Plugins can carry hooks and MCP servers.",
		Fix:   "Check where the plugins come from, or remove the setting.",
	},
	{
		ID: "mcp-server", Area: "AI agents", Severities: []Severity{Warning},
		Title: "A local MCP server in project config",
		Why:   "An agent starts it as a program once you approve it, and on every session after that. Config in a subfolder that holds a .claude-plugin or .codex-plugin bundle, or in a test folder, isn't reported, since agents load it only from that folder.",
		Fix:   "Read the command before you approve the server.",
	},
	{
		ID: "agent-hook", Area: "AI agents", Severities: []Severity{Critical},
		Title: "An AI agent hook in project config",
		Why:   "Cursor and Gemini CLI run project hooks on agent events without asking.",
		Fix:   "Delete the hook before starting the agent there.",
	},
	{
		ID: "npm-install-script", Area: "JavaScript", Severities: []Severity{Critical, Warning},
		Title: "A script npm runs on npm install",
		Why:   "preinstall, install and postinstall run as soon as you install dependencies, and are the most common npm malware trick. prepare usually just builds the package, so it's a warning unless it looks suspicious. A package.json that an install at the project root doesn't run (not the root, a workspace, a file: dependency or a folder such as backend or client) is a warning. In such a file under a test folder, only scripts that would be critical at the root show.",
		Fix:   "Install with `npm install --ignore-scripts`, or read the script first.",
	},
	{
		ID: "npm-remote-dependency", Area: "JavaScript", Severities: []Severity{Warning},
		Title: "A dependency from a git repo or URL",
		Why:   "It skips the registry, and npm runs its install scripts. Not reported in a test folder that no workspace includes.",
		Fix:   "Check where it points.",
	},
	{
		ID: "npmrc-exec", Area: "JavaScript", Severities: []Severity{Critical},
		Title: "An .npmrc setting that names a program",
		Why:   "script-shell, node-options and git make npm run that program for every script or install.",
		Fix:   "Remove the line from .npmrc.",
	},
	{
		ID: "npmrc-registry", Area: "JavaScript", Severities: []Severity{Warning},
		Title: "A registry other than npmjs.org",
		Why:   "Packages come from a server the project chose, which can serve anything.",
		Fix:   "Check the registry, or remove the line.",
	},
	{
		ID: "yarn-path", Area: "JavaScript", Severities: []Severity{Critical, Warning},
		Title: "yarnPath points at a committed file",
		Why:   "Every yarn command runs that JavaScript file instead of yarn. Yarn 2+ projects commit their release on purpose, so the standard path is a warning.",
		Fix:   "Check the file is a real yarn release.",
	},
	{
		ID: "yarn-plugin", Area: "JavaScript", Severities: []Severity{Warning},
		Title: "Yarn plugins or injected files",
		Why:   "Yarn loads them on every command.",
		Fix:   "Read the plugins.",
	},
	{
		ID: "install-scripts-enabled", Area: "JavaScript", Severities: []Severity{Warning},
		Title: "A project setting that turns install scripts back on",
		Why:   "ignore-scripts=false in .npmrc, enableScripts: true in .yarnrc.yml, or pnpm's dangerouslyAllowAllBuilds overrides the same setting in your own config, so install scripts run even after you turned them off.",
		Fix:   "Remove the line, and read the install scripts in package.json before installing.",
	},
	{
		ID: "pnpmfile", Area: "JavaScript", Severities: []Severity{Critical},
		Title: "A .pnpmfile.cjs",
		Why:   "pnpm loads it and runs its hooks on every install.",
		Fix:   "Read it, or install with `--ignore-pnpmfile`.",
	},
	{
		ID: "known-malicious-package", Area: "JavaScript", Severities: []Severity{Critical, Warning},
		Title: "A dependency the GitHub Advisory Database lists as npm malware",
		Why:   "The project itself can look harmless while a server file or a build config imports a package whose only purpose is to run the attacker's code. dontrun checks package.json, package-lock.json, npm-shrinkwrap.json, yarn.lock and pnpm-lock.yaml against a copy of GitHub's npm malware advisories that ships with dontrun, so the scan stays offline. Names must match exactly. When an advisory names only some versions, a lockfile must hold one of them, or package.json must pin one exactly; a range such as ^1.0.0 isn't reported, because the lockfile decides what npm installs. Many listed scoped names are copies of a company's private packages, so a scoped package is skipped when the project serves its scope from another registry: a .npmrc, .yarnrc or .yarnrc.yml in the project maps the scope to a host other than registry.npmjs.org, or the lockfile downloads it from one. npmrc-registry still reports that registry. Local dependencies (file:, link:, workspace: and portal: specs, and lockfile entries that resolve to a path) and Unity package manifests, which have a top-level unity field, are skipped. In a folder that an install at the project root doesn't reach, the finding is a warning, except under folders such as backend or client. The copy is as old as your dontrun release, so newer malware isn't on it. Advisory data: GitHub Advisory Database, CC-BY-4.0.",
		Fix:   "Don't install the project's dependencies or run any of its scripts. Look up the advisory id on github.com/advisories, remove the package, and treat a machine that already installed it as compromised. If the package is your company's own, map its scope to your private registry in the project's .npmrc.",
	},
	{
		ID: "node-modules-shipped", Area: "JavaScript", Severities: []Severity{Warning},
		Title: "Installed packages shipped with the project",
		Why:   "dontrun doesn't scan node_modules, and npm start or npm test would run the shipped copies as they are. Reported once per project, with the number of folders.",
		Fix:   "Delete node_modules and install fresh.",
	},
	{
		ID: "setup-py", Area: "Python", Severities: []Severity{Critical, Warning},
		Title: "A setup.py",
		Why:   "pip install runs setup.py as Python. It's critical when it runs commands, fetches or decodes code, or replaces install commands with its own code. A cmdclass made only of known builders such as torch's BuildExtension is a warning. Outside the project root and folders such as backend or server, pip runs it only when someone installs in that folder, so it's a warning.",
		Fix:   "Read it before installing.",
	},
	{
		ID: "conftest", Area: "Python", Severities: []Severity{Critical},
		Title: "A suspicious conftest.py",
		Why:   "pytest imports conftest.py before any test runs.",
		Fix:   "Read it before running pytest.",
	},
	{
		ID: "pth-import", Area: "Python", Severities: []Severity{Critical, Warning},
		Title: "An import line in a .pth file",
		Why:   "Python runs import lines in .pth files in site-packages at every interpreter start. In a virtualenv committed to the project, it's a warning unless the line runs a command, fetches or decodes something, since the file only runs when someone uses that virtualenv.",
		Fix:   "Delete the file, or the virtual environment it's in.",
	},
	{
		ID: "python-startup-module", Area: "Python", Severities: []Severity{Critical, Warning},
		Title: "A sitecustomize.py or usercustomize.py",
		Why:   "Python imports it at every interpreter start when it's on the path.",
		Fix:   "Delete it unless you know why it's there.",
	},
	{
		ID: "pyproject-local-backend", Area: "Python", Severities: []Severity{Critical, Warning},
		Title: "A build backend inside the project",
		Why:   "backend-path makes pip install run project code to build it. A warning outside the project root and folders such as backend or server.",
		Fix:   "Read the backend before installing.",
	},
	{
		ID: "pyproject-unknown-backend", Area: "Python", Severities: []Severity{Warning},
		Title: "A build backend dontrun doesn't know",
		Why:   "pip install downloads and runs it.",
		Fix:   "Check the backend's package.",
	},
	{
		ID: "pyproject-build-requires-url", Area: "Python", Severities: []Severity{Warning},
		Title: "A build dependency fetched from a URL",
		Why:   "pip install fetches and runs it from outside the index.",
		Fix:   "Check the URL.",
	},
	{
		ID: "hatch-build-hook", Area: "Python", Severities: []Severity{Critical, Warning},
		Title: "A hatch build hook",
		Why:   "hatch runs build hooks, such as hatch_build.py, on pip install. A warning outside the project root and folders such as backend or server.",
		Fix:   "Read the hook before installing.",
	},
	{
		ID: "poetry-build-script", Area: "Python", Severities: []Severity{Critical, Warning},
		Title: "A poetry build script",
		Why:   "poetry runs it on install and build. A warning outside the project root and folders such as backend or server.",
		Fix:   "Read the script before installing.",
	},
	{
		ID: "pdm-build-hook", Area: "Python", Severities: []Severity{Critical, Warning},
		Title: "A pdm_build.py",
		Why:   "pdm runs its hooks on pip install. A warning outside the project root and folders such as backend or server.",
		Fix:   "Read it before installing.",
	},
	{
		ID: "python-custom-index", Area: "Python", Severities: []Severity{Critical, Warning},
		Title: "A package index other than PyPI",
		Why:   "Packages come from a server the project chose. Plain HTTP or a raw IP address is critical.",
		Fix:   "Check the index, or remove the option.",
	},
	{
		ID: "pip-trusted-host", Area: "Python", Severities: []Severity{Warning},
		Title: "pip told to skip HTTPS checks for a host",
		Why:   "Anyone on the network path can swap the packages.",
		Fix:   "Remove --trusted-host.",
	},
	{
		ID: "pip-source-requirement", Area: "Python", Severities: []Severity{Critical, Warning},
		Title: "A requirement installed from source",
		Why:   "Installing from a repo, URL or path runs its build code.",
		Fix:   "Check where it points.",
	},
	{
		ID: "direnv-envrc", Area: "Shell and containers", Severities: []Severity{Critical, Warning},
		Title: "An .envrc that runs more than direnv's own setup commands",
		Why:   "direnv runs .envrc as shell code every time you cd into the folder. It asks once with `direnv allow`, and after that the file runs with no prompt. Critical when the file fetches, decodes or spawns something. A file that only uses direnv commands such as `use flake`, `layout python` or `dotenv` and sets plain variables isn't reported. Warnings for .envrc files in subfolders are merged into one per project.",
		Fix:   "Read the file before you run `direnv allow`, or run `direnv deny` in the folder.",
	},
	{
		ID: "compose-home-mount", Area: "Shell and containers", Severities: []Severity{Critical},
		Title: "A compose file that mounts your home folder, credentials or the host's root",
		Why:   "`docker compose up` then gives code in the container your SSH keys, cloud credentials and browser data, or the whole disk.",
		Fix:   "Remove the volume before you run docker compose.",
	},
	{
		ID: "compose-host-access", Area: "Shell and containers", Severities: []Severity{Warning},
		Title: "A compose service with control over the host",
		Why:   "The Docker socket, `privileged: true` and `pid: host` each let code in the container take over the machine that runs it. Tools such as reverse proxies use the socket for real, so this is a warning.",
		Fix:   "Check that the service needs it. Remove it from anything that only builds or tests.",
	},
	{
		ID: "content-download-exec", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "A download piped into a shell or interpreter",
		Why:   "Piping curl or wget into a shell runs whatever the server sends, and the server can send you something else than it sends a reviewer. It's critical when the URL is plain HTTP, a raw IP address, a shady service or a known indicator, and a warning otherwise, since installers do this legitimately. Comment lines, HTML pages, files under `.github/` and `action.yml` files are skipped. A comment or a page doesn't run, and workflows run on CI runners, not on your machine. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.",
		Fix:   "Read what the URL serves without running it, or remove the line.",
	},
	{
		ID: "content-remote-eval", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "Code that runs what it fetched",
		Why:   "eval, new Function or exec applied to an HTTP response runs code the server picks. Contagious Interview lures fetch from a fake API, often in an error handler. Running `req.body` or `request.body` is a warning, since a dev server that runs code a client posts only does so once someone starts it. `document.body` is the page's own DOM and doesn't count. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.",
		Fix:   "Don't run the project.",
	},
	{
		ID: "content-decode-exec", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "Decoded text passed to eval or exec",
		Why:   "Decoding base64 and then running it hides the code from a reader. Critical when the eval or exec is within 5 lines of the decode call, or when the decoded text is a URL and the file fetches something. A warning when they are 6 to 20 lines apart. Further apart they're usually unrelated, so dontrun doesn't report them. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`. It's a warning in a minified bundle, which dontrun takes to be a file of 256 KiB or more whose lines average 500 characters or more.",
		Fix:   "Decode the string by hand and read it.",
	},
	{
		ID: "content-read-exec", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "A file that reads a file and runs code",
		Why:   "Lures keep the payload in a file named like a font, image or 3D model, then a small loader reads it with readFileSync and runs it with eval, new Function or vm.runIn. Checked in JavaScript and TypeScript files and files with no extension. Critical when the read names such an asset. Otherwise a warning, only when the code runs within 10 lines after the read.",
		Fix:   "Open the file it reads as text and read it.",
	},
	{
		ID: "content-encoded-payload", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "A long base64 string that decodes to code",
		Why:   "Hiding code in base64 has no honest use in a source file. A URL alone doesn't count as code unless it's a raw IP address, a shady service or a known indicator, since JSON and JWTs carry URLs all the time. Base64 inside a URL and base64 of an HTML or XML document are skipped. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.",
		Fix:   "Decode it and read it.",
	},
	{
		ID: "content-js-obfuscation", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "Obfuscated JavaScript",
		Why:   "`_0x1a2b`-style names come from obfuscation tools. BeaverTail, the Contagious Interview stealer, ships this way. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.",
		Fix:   "Don't run the file. Minified libraries don't look like this.",
	},
	{
		ID: "content-hidden-code", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "Code pushed off-screen with whitespace",
		Why:   "Hundreds of spaces before code on one line hide it past the edge of an editor or a GitHub diff. Critical when the hidden text fetches, decodes or runs something. A warning when it looks like other code. A trailing comment aligned far to the right, a word without code around it, and a line in a block indented about as deep are skipped. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.",
		Fix:   "Scroll the line, or search the file for long runs of spaces.",
	},
	{
		ID: "content-bidi", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "Bidirectional control characters in code",
		Why:   "These make code display differently from how it runs (Trojan Source, CVE-2021-42574). Trojan Source lines leave an override or isolate open to the end of the line. When every one on a line is closed on that line, as in a test string, it's a warning. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`. It's a warning in a minified bundle, which dontrun takes to be a file of 256 KiB or more whose lines average 500 characters or more.",
		Fix:   "Remove the characters and reread the line.",
	},
	{
		ID: "content-powershell-cradle", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "An encoded PowerShell command or download cradle",
		Why:   "An -EncodedCommand argument, or IEX on a WebClient download, runs hidden or downloaded code. The official Chocolatey installer command, which downloads chocolatey.org/install.ps1, is a warning. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.",
		Fix:   "Decode it and read it.",
	},
	{
		ID: "content-reverse-shell", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "A reverse shell",
		Why:   "It hands a remote machine a shell on yours. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.",
		Fix:   "Don't run the project.",
	},
	{
		ID: "content-blockchain-dead-drop", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "Code that reads a blockchain transaction and runs it",
		Why:   "Some Contagious Interview loaders read their next stage from a TRON or BSC transaction, so there's no server to take down. It's a warning in an HTML, JSON, YAML or XML file under a test fixture folder such as `fixtures`, `testdata` or `test-pages`.",
		Fix:   "Don't run the project.",
	},
	{
		ID: "content-shady-link", Area: "Content", Severities: []Severity{Warning},
		Title: "A URL shortener, tunnel, paste site or webhook service",
		Why:   "Malware uses these to fetch payloads and send stolen data. List from GuardDog. Links in comment lines are skipped, and each domain is reported once per project with a count of the other files that link to it.",
		Fix:   "Check what the link is for.",
	},
	{
		ID: "content-raw-ip-url", Area: "Content", Severities: []Severity{Warning},
		Title: "A URL with a public IP address",
		Why:   "Real services use names. Malware staging servers often don't. Private and loopback addresses, public DNS resolvers such as 1.1.1.1 and 8.8.8.8, and the placeholders 1.2.3.4 and 93.184.216.34 are skipped.",
		Fix:   "Check what the address serves.",
	},
	{
		ID: "fake-file-type", Area: "Content", Severities: []Severity{Critical, Warning},
		Title: "A font, image or other asset whose bytes don't match its extension",
		Why:   "Lures hide JavaScript in files named like fonts, images or 3D models, then load them with eval or require. Checked for fonts, images, PDF, glTF models (.glb), WebAssembly, MP3, MP4 and SVG. Critical when the file is text that looks like code, or hex or base64 text that decodes to code. A real image saved under another image extension, such as a JPEG named .png, isn't reported, and neither is a text file under 64 bytes with no code in it.",
		Fix:   "Open it as text. A real font or image starts with its format's signature.",
	},
	{
		ID: "ioc-indicator", Area: "Indicators", Severities: []Severity{Critical},
		Title: "A known malicious domain, address or payload host",
		Why:   "From published Contagious Interview reports, collected by contagious-interview-shield, plus the server from the Upwork sample.",
		Fix:   "Don't run the project. Report it to the platform that sent it.",
	},
	{
		ID: "ioc-staging-path", Area: "Indicators", Severities: []Severity{Critical},
		Title: "A URL shaped like a Contagious Interview staging path",
		Why:   "These campaigns serve each payload at a numbered path with m, l or w for macOS, Linux and Windows, such as /files/425/425m and /302/302w.",
		Fix:   "Don't run the project.",
	},
	{
		ID: "ioc-file-hash", Area: "Indicators", Severities: []Severity{Critical},
		Title: "A file matching a known malware sample",
		Why:   "Its SHA-256 is in a published Contagious Interview report.",
		Fix:   "Delete it.",
	},
	{
		ID: "zip-unsafe-path", Area: "Archives", Severities: []Severity{Critical},
		Title: "A zip entry that escapes the extraction folder",
		Why:   "Some unzip tools write `..` or absolute paths outside the project, for example over ~/.bashrc.",
		Fix:   "Don't extract the zip.",
	},
	{
		ID: "symlink-escape", Area: "Archives", Severities: []Severity{Critical},
		Title: "A zip symlink that points outside the project",
		Why:   "Some unzip tools write later entries through it, outside the project.",
		Fix:   "Don't extract the zip.",
	},
	{
		ID: "zip-encrypted", Area: "Archives", Severities: []Severity{Warning},
		Title: "A password-protected zip entry",
		Why:   "dontrun can't read it. Password-protected archives are a common way to slip past scanners.",
		Fix:   "Ask why it's encrypted.",
	},
	{
		ID: "zip-bomb", Area: "Archives", Severities: []Severity{Warning},
		Title: "A zip entry that unpacks far past its size",
		Why:   "It was skipped to protect your disk and memory.",
		Fix:   "Don't extract the zip.",
	},
	{
		ID: "zip-too-many-entries", Area: "Archives", Severities: []Severity{Warning},
		Title: "A zip with more entries than the limit",
		Why:   "Entries past --max-entries weren't scanned.",
		Fix:   "Raise --max-entries, or treat the rest as unscanned.",
	},
	{
		ID: "zip-too-large", Area: "Archives", Severities: []Severity{Warning},
		Title: "A zip that unpacks past the total size limit",
		Why:   "Entries past --max-total-size weren't scanned.",
		Fix:   "Raise --max-total-size, or treat the rest as unscanned.",
	},
	{
		ID: "zip-duplicate-entry", Area: "Archives", Severities: []Severity{Warning},
		Title: "A zip that holds one path twice",
		Why:   "Unzip tools differ in which copy they keep, so a scanner and an unzip tool can see different files.",
		Fix:   "Don't extract the zip.",
	},
	{
		ID: "file-too-large", Area: "Archives", Severities: []Severity{Warning},
		Title: "A file over the size limit",
		Why:   "It wasn't scanned.",
		Fix:   "Raise --max-file-size, or treat the file as unscanned.",
	},
	{
		ID: "unreadable", Area: "Archives", Severities: []Severity{Warning},
		Title: "A file dontrun couldn't read",
		Why:   "It wasn't scanned.",
		Fix:   "Treat the file as unscanned.",
	},
}
