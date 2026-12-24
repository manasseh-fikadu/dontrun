package dontrun

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

const maxRefs = 200

// scanAll scans the files as given, then every branch and tag of each repo
// inside them. It also returns the refs it scanned.
func scanAll(tree Tree, limits Limits, branches bool) (findings []Finding, scanned []string) {
	findings = scan(tree)
	if !branches {
		return findings, nil
	}

	// A finding already in the working tree isn't repeated for each branch
	// that has it too. What's left is what a checkout would bring in.
	seen := map[string]bool{}
	for _, f := range findings {
		seen[f.key()] = true
	}
	// Branch-only findings are merged when they differ only in line or
	// snippet. The line and snippet shown are from the first ref.
	type refKey struct {
		severity            Severity
		rule, path, message string
	}
	var onRefs []*Finding
	byKey := map[refKey]*Finding{}

	repos := gitDirs(tree)
	for _, gitDir := range repos {
		reader := newObjectReader(tree, gitDir, limits)
		refs := readRefs(tree, gitDir)
		if len(refs) > maxRefs {
			findings = append(findings, newFinding(Warning, "git-too-many-refs", gitDir, fmt.Sprintf(
				"repo has %d branches and tags; only the first %d were scanned", len(refs), maxRefs)))
			refs = refs[:maxRefs]
		}
		// Findings per commit tree, since many refs often share one.
		byTree := map[string][]Finding{}
		nested := workTree(gitDir)
		for _, ref := range refs {
			label := shortRef(ref.name)
			if len(repos) > 1 {
				folder := strings.TrimRight(nested, "/")
				if folder == "" {
					folder = "."
				}
				label = folder + ": " + label
			}
			budget := newBudgetFinding(gitDir, label)
			commit, err := reader.peelToCommit(ref.sha)
			if err == nil && commit == "" {
				continue
			}
			var t *refTree
			if err == nil {
				t, err = newRefTree(reader, commit, nested, limits)
			}
			if errors.Is(err, errBudget) {
				findings = append(findings, budget)
				break
			}
			if err != nil {
				findings = append(findings, newFinding(Warning, "git-ref-unreadable", gitDir,
					fmt.Sprintf("couldn't read %s: %v", label, err)))
				continue
			}
			scanned = append(scanned, label)
			found, ok := byTree[t.treeID]
			if !ok {
				found = scan(t)
				byTree[t.treeID] = found
			}
			if t.truncated {
				findings = append(findings, budget)
			}
			for _, f := range found {
				if seen[f.key()] {
					continue
				}
				key := refKey{f.Severity, f.Rule, f.Path, f.Message}
				merged := byKey[key]
				if merged == nil {
					merged = &f
					byKey[key] = merged
					onRefs = append(onRefs, merged)
				}
				if !slices.Contains(merged.Refs, label) {
					merged.Refs = append(merged.Refs, label)
				}
			}
			if t.truncated {
				break
			}
		}
	}
	for _, f := range onRefs {
		findings = append(findings, *f)
	}
	sortFindings(findings)
	return findings, scanned
}

func newBudgetFinding(gitDir, label string) Finding {
	return newFinding(Warning, "git-budget-exhausted", gitDir, "stopped at "+label+": unpacking git "+
		"objects reached the total size limit, so it and the branches after it were scanned in part "+
		"or not at all")
}
