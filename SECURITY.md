# Security policy

## Reporting a vulnerability

Report security bugs privately through GitHub: open the
[Security tab](https://github.com/wubeZ/dontrun/security) and choose
"Report a vulnerability". Don't open a public issue for them.

You'll get a reply within 7 days. Once a fix is released, the advisory
credits you unless you ask not to be named.

Only the latest release gets security fixes.

## What dontrun promises

dontrun reads files and reports what it finds. When it scans a folder or zip:

- It never runs anything from the project: no git, no hooks, no package
  manager, no interpreter.
- It never extracts a zip or writes into the scanned folder. Zips are read
  in place.
- It reads `.git` with its own object reader, never with the `git` binary.
- It stops at size, entry and compression limits, so a zip bomb or a
  hostile pack file can't exhaust memory or disk.
- Its output escapes terminal control codes and bidirectional characters, so
  a file can't rewrite what you see in the terminal.

Any way to break one of these is a security bug. Examples: a file that makes
dontrun run code, write a file, follow a symlink out of
the scanned folder, hang, or print raw escape codes.

## What it doesn't promise

dontrun looks for known ways code runs on its own. It is not an antivirus
and can't prove a project is safe.

- It misses code that only runs when you run the project yourself, such as
  a backdoor in `app.py` that starts with the server.
- It misses new tricks it has no rule for, and payloads written to dodge its
  patterns.
- A clean scan means "nothing found", not "safe". Open untrusted projects in
  a throwaway VM or container anyway.

A missed detection or a false positive is a normal bug. Report it with the
"Missed detection" or "False positive" issue form.
