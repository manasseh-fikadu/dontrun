# dontrun in Go

A straight port of `src/dontrun`, module by module, with the same patterns and the same passes over the files. It hasn't been optimized: it's here to compare against the Python version.

```sh
go build -o go/bin/dontrun ./go/cmd/dontrun
go/bin/dontrun path/to/project
```

It needs cgo, because the check on `cmdclass` in `setup.py` uses tree-sitter. `go.mod` and `embed.go` are at the top of the repo so the build can embed `src/dontrun/data/malicious_npm.tsv`, which Go only allows from the same folder down.

It has the same commands, options, exit codes and output as the Python version.

## Check it against the Python version

Run the Python tests against this binary. The `testhooks` build tag lets the tests swap in their own advisories, file hashes and platform.

```sh
go build -tags testhooks -o go/bin/dontrun ./go/cmd/dontrun
DONTRUN_PORT=$PWD/go/bin/dontrun PYTHONPATH=bench uv run pytest -p parity
```

Or compare its reports on any folder or zip:

```sh
uv run python bench/parity.py --port go/bin/dontrun path/to/project
```

`bench/bench.py` times the two against each other.

## Differences

- Zip entries packed with bzip2 or LZMA are reported as unreadable.
- It doesn't check that a zip entry's two copies of its name match, as Python's `zipfile` does.
- `\b` in a pattern without lookarounds only knows ASCII letters, so it can match next to an accented one.
- `--help` and some error messages are worded differently.
- A `setup.py` that only `tree-sitter` or only Python's `ast` can parse can get a different severity for its `cmdclass`.
