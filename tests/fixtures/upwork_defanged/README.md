# Defanged Upwork sample

A harmless copy of the shape of the "assessment" repo from the 2026-12-22
Upwork job post (see the README). `project/` holds the working tree, `hooks/`
holds the git hooks, and `branches/assessment/` holds the files that differ on
the `assessment` branch. The `upwork_repo` fixture in `tests/conftest.py`
builds a real `.git` folder from them at test time, because git won't commit a
nested `.git` folder. As in the original, `Assessment.md` is empty on `main`
and the brief is only on `assessment`. The brief's wording is made up.

The hooks keep the original structure but fetch from 203.0.113.1, an address
in TEST-NET-3 (RFC 5737) that is reserved for documentation and never routes.
The original fetched `http://13.141.18.63:8080/files/425/425m` (macOS and
Linux) and `.../425w` (Windows).
