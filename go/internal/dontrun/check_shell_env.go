package dontrun

import (
	"cmp"
	"fmt"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Files that run when you enter a folder or start its containers: direnv and
// docker compose.
//
// YAML is read line by line. That covers the short (- ~/.ssh:/root/.ssh) and
// long (source: ~) volume forms.

// plainValue has no command substitution, pipe or chaining. $(pwd) is allowed.
const plainValue = `("([^"` + "`" + `$\\]|\$\{?\w+\}?|\$\(pwd\))*"|'[^']*'|([^\s"'` + "`" + `$;|&<>()]|\$\{?\w+\}?|\$\(pwd\))*)`

var direnvSafe = fullRe(
	`(use|layout|dotenv|dotenv_if_exists|source_env|source_env_if_exists|source_up|`+
		`source_up_if_exists|watch_file|watch_dir|PATH_add|path_add|MANPATH_add|strict_env|`+
		`unstrict_env|env_vars_required|log_status|log_error|unset)(\s+`+plainValue+`)*\s*|`+
		`(export\s+)?[A-Za-z_]\w*=`+plainValue+`\s*|`+
		// Env managers installed on your PATH, not shipped in the project.
		`eval\s+"\$\((devbox|lorri|nix|mise|asdf|pyenv|rbenv|nodenv|goenv|conda|flox|fnm|`+
		`direnv|devenv|pixi|rye|uv)\s[^"`+"`"+`;|&$()<>]*\)"\s*`, "")

// envrcBad is fetching, decoding or a raw socket. Plain eval "$(tool ...)" is
// how devbox, lorri and others hook into direnv, so eval alone isn't enough.
var envrcBad = newRe(
	`\b(curl|wget|Invoke-WebRequest|iwr|irm)\b|base64|\|\s*(ba|z|da)?sh\b|/dev/(tcp|udp)/|`+
		`\bpython[0-9.]*\s+-c\b|\bnode\s+-e\b|\bnc\s+-e\b|openssl\s+enc\b|\\x[0-9a-f]{2}`, "i")

func envrc(path, text string) []Finding {
	unusual, unusualLine := 0, ""
	for i, line := range splitlines(text) {
		line = strip(line)
		if line == "" || line[0] == '#' {
			continue
		}
		if envrcBad.matches(line) || hasRawIPURL(line) {
			return []Finding{newFinding(Critical, "direnv-envrc", path, "direnv runs this on cd once "+
				"allowed, and it fetches, decodes or spawns something").at(i + 1).snippet(line)}
		}
		if unusual == 0 && !direnvSafe.matches(line) {
			unusual, unusualLine = i+1, line
		}
	}
	if unusual == 0 {
		return nil
	}
	return []Finding{newFinding(Warning, "direnv-envrc", path, "direnv runs this as shell code every "+
		"time you cd into the folder, once allowed").at(unusual).snippet(unusualLine)}
}

var (
	composeFile = fullRe(`(docker-)?compose(\.[\w.-]+)?\.ya?ml`, "i")
	shortVolume = matchRe(`-\s*["']?([^"'\s]+)`, "")
	longSource  = matchRe(`source:\s*["']?([^"'\s]+)`, "")
	homeVar     = newRe(`\$\{(HOME|USERPROFILE)(:?-[^}]*)?\}|\$(HOME|USERPROFILE)\b|%USERPROFILE%`, "")
	homeDir     = fullRe(`(~|/(Users|home)/[^/]+|/root|[A-Za-z]:[/\\]Users[/\\][^/\\]+)(/(.*))?`, "i")
	secrets     = fullRe(`\.ssh|\.aws|\.gnupg|\.kube|\.config|\.docker|\.azure|\.gcloud|\.netrc|\.npmrc|`+
		`\.git-credentials|Library`, "")
	privileged      = matchRe(`privileged:\s*["']?(true|yes)\b`, "i")
	pidHost         = matchRe(`pid:\s*["']?host\b`, "")
	trailingComment = newRe(`\s+#.*$`, "")
)

// hostPath is the host side of host:container[:mode], keeping ${VAR:-default} whole.
func hostPath(spec string) string {
	first, size := utf8.DecodeRuneInString(spec)
	depth := 0
	for i, r := range spec {
		switch r {
		case '{':
			depth++
		case '}':
			depth--
		case ':':
			isDrive := i == size && unicode.IsLetter(first)
			if depth == 0 && !isDrive {
				return spec[:i]
			}
		}
	}
	return spec
}

// mountRisk is why mounting src from the host is dangerous, or "".
func mountRisk(src string) string {
	src = strings.ReplaceAll(homeVar.replaceAll(src, "~"), `\`, "/")
	src = strings.TrimRight(src, "/")
	if src == "" {
		return "mounts the host's root folder"
	}
	home := homeDir.find(src)
	if home == nil {
		return ""
	}
	first := before(home.group(4), "/")
	switch {
	case home.group(4) == "":
		return "mounts your home folder"
	case secrets.matches(first):
		return "mounts ~/" + first + " from your home folder"
	}
	return ""
}

func compose(path, text string) []Finding {
	var out []Finding
	for i, line := range splitlines(text) {
		line = strip(trailingComment.replaceAll(line, ""))
		if line == "" || line[0] == '#' {
			continue
		}
		access := func(message string) {
			out = append(out, newFinding(Warning, "compose-host-access", path, message).at(i+1).snippet(line))
		}
		src, found := "", true
		if m := longSource.find(line); m != nil {
			src = m.group(1)
		} else if m := shortVolume.find(line); m != nil {
			src = hostPath(m.group(1))
		} else {
			found = false
		}
		if found {
			if why := mountRisk(src); why != "" {
				out = append(out, newFinding(Critical, "compose-home-mount", path, why).at(i+1).snippet(line))
			} else if strings.HasSuffix(src, "docker.sock") {
				access("mounts the Docker socket, which gives the container root on the host")
			}
		}
		if privileged.matches(line) || pidHost.matches(line) {
			access("runs a container with access to the host's devices or processes")
		}
	}
	return out
}

func checkShellEnv(tree Tree) []Finding {
	var out []Finding
	roots := projectRoots(tree)
	// Warnings for .envrc files below a project root, merged per project below.
	var projects []string
	nested := map[string][]Finding{}
	for _, e := range tree.entries().list {
		if !e.isFile() || isVendored(e.path) || strings.Contains("/"+e.path, "/.git/") {
			continue
		}
		check := compose
		isEnvrc := basename(e.path) == ".envrc"
		if isEnvrc {
			check = envrc
		} else if !composeFile.matches(basename(e.path)) {
			continue
		}
		text, ok := readText(tree, e.path)
		if !ok {
			continue
		}
		root := rootOf(roots, e.path)
		for _, f := range check(e.path, text) {
			if !isEnvrc || f.Severity == Critical || parent(e.path) == root {
				out = append(out, f)
				continue
			}
			if nested[root] == nil {
				projects = append(projects, root)
			}
			nested[root] = append(nested[root], f)
		}
	}
	// One warning per project for .envrc files in subfolders. Examples and
	// templates often hold several, and direnv runs each one only after
	// `direnv allow` in that folder.
	for _, root := range projects {
		found := nested[root]
		first := slices.MinFunc(found, func(a, b Finding) int { return cmp.Compare(a.Path, b.Path) })
		if len(found) > 1 {
			first.Message += fmt.Sprintf(". The project has %d .envrc files in subfolders that do more "+
				"than direnv's own setup, this one first", len(found))
		}
		out = append(out, first)
	}
	return out
}
