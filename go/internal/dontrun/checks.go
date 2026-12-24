package dontrun

import "strings"

var checks = []func(Tree) []Finding{
	checkGitHooks,
	checkGitConfig,
	checkGitFiles,
	checkEditors,
	checkAIAgents,
	checkJavaScript,
	checkNpmPackages,
	checkPython,
	checkShellEnv,
	checkContent,
}

// scan runs every check and returns all findings, most severe first.
func scan(tree Tree) []Finding {
	var found []Finding
	for _, check := range checks {
		found = append(found, check(tree)...)
	}
	// A file a specific check already reported doesn't also get the generic
	// content findings, which would repeat the same line. Indicators and
	// fake file types still show, since they add something new.
	isContent := func(f Finding) bool { return strings.HasPrefix(f.Rule, "content-") }
	specific := map[string]bool{}
	for _, f := range found {
		if !isContent(f) {
			specific[f.Path] = true
		}
	}
	var out []Finding
	seen := map[string]bool{}
	add := func(f Finding) {
		if key := f.key(); !seen[key] {
			seen[key] = true
			out = append(out, f)
		}
	}
	for _, f := range found {
		if !isContent(f) || !specific[f.Path] {
			add(f)
		}
	}
	for _, issue := range tree.issues() {
		isNoise := issue.Rule == "file-too-large" && (isVendored(issue.Path) || inCacheDir(issue.Path))
		if !isNoise {
			add(issue)
		}
	}
	sortFindings(out)
	return out
}
