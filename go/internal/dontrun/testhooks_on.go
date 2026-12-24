//go:build testhooks

package dontrun

import "os"

// testHook lets bench/parity.py swap in the lists the Python tests patch.
// Never in a release build.
func testHook(name string) string { return os.Getenv(name) }
