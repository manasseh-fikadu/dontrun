// Package dontrun holds the data files the Go version shares with the Python
// one. It sits at the top of the repo because go:embed can't reach files outside
// its own folder.
package dontrun

import _ "embed"

// MaliciousNpm is the OpenSSF list of malicious npm packages.
//
//go:embed src/dontrun/data/malicious_npm.tsv
var MaliciousNpm string
