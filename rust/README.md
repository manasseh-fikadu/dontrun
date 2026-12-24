# dontrun in Rust

A straight port of `src/dontrun`, module by module, with the same patterns and the same passes over the files. It hasn't been optimized: it's here to compare against the Python version.

```sh
cargo build --release --manifest-path rust/Cargo.toml
rust/target/release/dontrun path/to/project
```

It has the same commands, options, exit codes and output as the Python version.

## Check it against the Python version

Run the Python tests against this binary. The `test-hooks` feature lets the tests swap in their own advisories, file hashes and platform.

```sh
cargo build --release --features test-hooks --manifest-path rust/Cargo.toml
DONTRUN_PORT=$PWD/rust/target/release/dontrun PYTHONPATH=bench uv run pytest -p parity
```

Or compare its reports on any folder or zip:

```sh
uv run python bench/parity.py --port rust/target/release/dontrun path/to/project
```

`bench/bench.py` times the two against each other.

## Differences

- Zip entries packed with bzip2 or LZMA are reported as unreadable.
- It doesn't check that a zip entry's two copies of its name match, as Python's `zipfile` does.
- `--help` and some error messages are worded differently.
- A `setup.py` that only `tree-sitter` or only Python's `ast` can parse can get a different severity for its `cmdclass`.
