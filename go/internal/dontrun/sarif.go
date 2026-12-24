package dontrun

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

const repoURL = "https://github.com/wubeZ/dontrun"

func sarifLevel(severity Severity) string {
	if severity == Critical {
		return "error"
	}
	return "warning"
}

func sarifRule(r *Rule) *Object {
	name := ""
	for word := range strings.SplitSeq(r.ID, "-") {
		name += strings.ToUpper(word[:1]) + word[1:]
	}
	// GitHub maps 9.0 and above to critical and 4.0 to 6.9 to medium.
	score := "5.0"
	if r.Severities[0] == Critical {
		score = "9.0"
	}
	return object(
		"id", r.ID,
		"name", name,
		"shortDescription", object("text", r.Title),
		"fullDescription", object("text", r.Why),
		"help", object("text", r.Why+"\n\nWhat to do: "+r.Fix),
		"helpUri", repoURL+"/blob/main/docs/rules.md#"+r.ID,
		"defaultConfiguration", object("level", sarifLevel(r.Severities[0])),
		"properties", object(
			"tags", []string{"security", strings.ToLower(r.Area)},
			"security-severity", score,
		),
	)
}

func fingerprint(f Finding) string {
	key := strings.Join([]string{f.Rule, f.Path, f.snippetText(), strings.Join(f.Refs, ",")}, "\x00")
	sum := sha256.Sum256([]byte(key))
	return hex.EncodeToString(sum[:])
}

// quotePath is urllib.parse.quote(path, safe="/").
func quotePath(path string) string {
	var out strings.Builder
	for _, b := range []byte(path) {
		if isName([]byte{b}, "_.-~/") {
			out.WriteByte(b)
		} else {
			fmt.Fprintf(&out, "%%%02X", b)
		}
	}
	return out.String()
}

func sarifResult(f Finding) *Object {
	region := object("startLine", max(f.Line, 1))
	if snippet := f.snippetText(); snippet != "" {
		region.set("snippet", object("text", snippet))
	}
	message := f.Message
	if len(f.Refs) > 0 {
		message += fmt.Sprintf(" (on branches and tags %s, not in the files as given)", shownRefs(f.Refs))
	}
	out := object(
		"ruleId", f.Rule,
		"ruleIndex", slices.IndexFunc(rules, func(r Rule) bool { return r.ID == f.Rule }),
		"level", sarifLevel(f.Severity),
		"message", object("text", message),
		"locations", []any{object(
			"physicalLocation", object(
				"artifactLocation", object("uri", quotePath(f.Path), "uriBaseId", "%SRCROOT%"),
				"region", region,
			),
		)},
		"partialFingerprints", object("dontrun/v1", fingerprint(f)),
	)
	if len(f.Refs) > 0 {
		out.set("properties", object("refs", f.Refs))
	}
	return out
}

func toSARIF(findings []Finding, refsScanned []string) string {
	ruleRows, results := []any{}, []any{}
	for i := range rules {
		ruleRows = append(ruleRows, sarifRule(&rules[i]))
	}
	for _, f := range findings {
		results = append(results, sarifResult(f))
	}
	return dumps(object(
		"$schema", "https://json.schemastore.org/sarif-2.1.0.json",
		"version", "2.1.0",
		"runs", []any{object(
			"tool", object("driver", object(
				"name", "dontrun",
				"version", Version,
				"semanticVersion", Version,
				"informationUri", repoURL,
				"rules", ruleRows,
			)),
			"results", results,
			"columnKind", "unicodeCodePoints",
			"properties", object("refsScanned", refsScanned),
		)},
	))
}
