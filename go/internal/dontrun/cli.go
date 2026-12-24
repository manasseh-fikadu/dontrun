package dontrun

import (
	"errors"
	"fmt"
	"math"
	"os"
	"slices"
	"strings"

	"github.com/spf13/pflag"
)

// Command line: `dontrun <folder or .zip>`.
//
// Exit codes: 0 clean, 1 warnings, 2 critical, 3 dontrun couldn't scan. Usage
// errors also exit 3, so they never look like a critical finding.

const exitError = 3

const scanHelp = `usage: dontrun [options] target

Report every place in a folder or zip where code could run on its own when you
open, install, test or commit it. Reads files only; runs nothing.

options:
%s
Exit codes: 0 clean, 1 warnings, 2 critical, 3 couldn't scan. Run 'dontrun
explain' to list the rules, or 'dontrun explain RULE' for one. Run 'dontrun demo'
to scan a harmless copy of a booby-trapped repo, or 'dontrun harden' to check
your own git, editor and npm settings.
`

const demoHelp = `usage: dontrun demo [--json | --sarif]

Scan a harmless copy of a booby-trapped repo, built in memory.

options:
%s`

const hardenHelp = `usage: dontrun harden [--json]

Check your own git, editor and npm settings. Reads them; changes nothing.

options:
%s`

func newFlags(help string) *pflag.FlagSet {
	flags := pflag.NewFlagSet("dontrun", pflag.ContinueOnError)
	flags.SortFlags = false
	flags.Usage = func() { fmt.Printf(help, flags.FlagUsages()) }
	return flags
}

// parse returns an exit code and false when there is nothing left to run.
func parse(flags *pflag.FlagSet, args []string, positional int) (int, bool) {
	err := flags.Parse(args)
	if errors.Is(err, pflag.ErrHelp) {
		return 0, false
	}
	if version := flags.Lookup("version"); err == nil && version != nil && version.Changed {
		fmt.Println("dontrun " + Version)
		return 0, false
	}
	switch {
	case err != nil:
	case flags.NArg() < positional:
		err = errors.New("the following arguments are required: target")
	case flags.NArg() > positional:
		err = fmt.Errorf("unrecognized arguments: %s", strings.Join(flags.Args()[positional:], " "))
	default:
		return 0, true
	}
	return usageError(err), false
}

func usageError(err error) int {
	fmt.Fprintf(os.Stderr, "usage: dontrun [options] target\ndontrun: error: %s\n", safe(err.Error()))
	return exitError
}

type format struct{ json, sarif *bool }

func formatFlags(flags *pflag.FlagSet) format {
	return format{
		flags.Bool("json", false, "print JSON instead of text"),
		flags.Bool("sarif", false, "print SARIF 2.1.0, for GitHub code scanning"),
	}
}

func (f format) check() error {
	if *f.json && *f.sarif {
		return errors.New("argument --sarif: not allowed with argument --json")
	}
	return nil
}

func useColor() bool {
	info, err := os.Stdout.Stat()
	_, off := os.LookupEnv("NO_COLOR")
	return err == nil && info.Mode()&os.ModeCharDevice != 0 && !off
}

func explain(args []string) int {
	if len(args) == 0 {
		width := 0
		for _, r := range rules {
			width = max(width, len(r.ID))
		}
		for _, r := range rules {
			fmt.Printf("%-*s  %s\n", width, r.ID, r.Title)
		}
		return 0
	}
	rule := ruleByID[args[0]]
	if rule == nil {
		fmt.Fprintf(os.Stderr, "dontrun: no rule named %s; run 'dontrun explain' for the list\n",
			repr(safe(args[0])))
		return exitError
	}
	fmt.Println(ruleText(rule))
	return 0
}

func (f format) report(label string, findings []Finding, scanned []string) int {
	switch {
	case *f.json:
		fmt.Println(toJSON(label, findings, scanned))
	case *f.sarif:
		fmt.Println(toSARIF(findings, scanned))
	default:
		fmt.Println(toText(label, findings, useColor(), scanned))
	}
	return exitCode(findings)
}

func runDemo(args []string) int {
	flags := newFlags(demoHelp)
	format := formatFlags(flags)
	if code, ok := parse(flags, args, 0); !ok {
		return code
	}
	if err := format.check(); err != nil {
		return usageError(err)
	}
	findings, scanned, err := demoScan()
	if err != nil {
		fmt.Fprintf(os.Stderr, "dontrun: %s\n", err)
		return exitError
	}
	return format.report(demoLabel, findings, scanned)
}

func runHarden(args []string) int {
	flags := newFlags(hardenHelp)
	asJSON := flags.Bool("json", false, "print JSON instead of text")
	if code, ok := parse(flags, args, 0); !ok {
		return code
	}
	areas := harden()
	if *asJSON {
		fmt.Println(hardenJSON(areas))
	} else {
		fmt.Println(hardenText(areas, useColor()))
	}
	return hardenExitCode(areas)
}

func megabytes(n uint64) int64 { return int64(min(n, math.MaxInt64/mib)) * mib }

func runScan(args []string) int {
	limits := defaultLimits()
	flags := newFlags(scanHelp)
	format := formatFlags(flags)
	flags.Bool("version", false, "print the version and exit")
	noBranches := flags.Bool("no-branches", false, "scan only the files as given, not every branch and tag in .git")
	severity := flags.String("min-severity", "warning",
		"hide findings below this severity, warning or critical; the exit code follows what's shown")
	exclude := flags.StringArray("exclude", nil, "hide findings in paths matching this `GLOB`, such as 'tests/*' (repeatable)")
	fileSize := flags.Uint64("max-file-size", uint64(limits.maxFileSize/mib), "skip files bigger than this many `MB`")
	totalSize := flags.Uint64("max-total-size", uint64(limits.maxTotalSize/mib),
		"stop reading a zip past this unpacked size in `MB`")
	flags.IntVar(&limits.maxEntries, "max-entries", limits.maxEntries, "read at most `N` zip entries")
	flags.Float64Var(&limits.maxRatio, "max-ratio", limits.maxRatio,
		"skip zip entries that unpack more than `R` times their size")
	if code, ok := parse(flags, args, 1); !ok {
		return code
	}
	err := format.check()
	if err == nil && *severity != "warning" && *severity != "critical" {
		err = fmt.Errorf("argument --min-severity: invalid choice: %s (choose from warning, critical)",
			repr(*severity))
	}
	if err != nil {
		return usageError(err)
	}
	limits.maxFileSize, limits.maxTotalSize = megabytes(*fileSize), megabytes(*totalSize)

	target := pathStr(flags.Arg(0))
	tree, err := openTree(target, limits)
	if err != nil {
		fmt.Fprintf(os.Stderr, "dontrun: %s\n", safe(err.Error()))
		return exitError
	}
	findings, scanned := scanAll(tree, limits, !*noBranches)
	findings = slices.DeleteFunc(findings, func(f Finding) bool {
		return *severity == "critical" && f.Severity != Critical ||
			slices.ContainsFunc(*exclude, func(glob string) bool { return fnmatch(f.Path, glob) })
	})
	return format.report(target, findings, scanned)
}

// Run runs dontrun with the arguments after the program name and returns the exit code.
func Run(args []string) int {
	// explain, demo and harden are words, not flags, so a folder with one of
	// those names needs a path such as ./explain.
	if len(args) > 0 {
		switch args[0] {
		case "explain":
			return explain(args[1:])
		case "demo":
			return runDemo(args[1:])
		case "harden":
			return runHarden(args[1:])
		}
	}
	return runScan(args)
}
