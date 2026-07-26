# HANDOFF.md

## What we built

`parser.py` — a Python CLI tool that parses Sysmon Event ID 1 (Process Creation) XML logs and
prints extracted fields as JSON. It handles both a single `<Event>` root and a multi-event
`<Events>` root, and supports filtering results by process image, user, integrity level, and
command line.

Files in this project:
- `parser.py` — the tool itself (stdlib only: `argparse`, `json`, `xml.etree.ElementTree`; no
  external dependencies, no requirements.txt needed).
- `samples/event1.xml` — single-event sample: `whoami.exe` spawned by `cmd.exe`.
- `samples/multi_events.xml` — multi-event sample: 3 chained process creations
  (`whoami.exe` ← `cmd.exe`, `powershell.exe` ← `cmd.exe`, `net.exe` ← `powershell.exe`),
  with mixed `IntegrityLevel` values (Medium, Medium, High) for testing filters.
- `samples/malformed.xml` — deliberately broken XML (unclosed tag) for testing error handling.
- `CLAUDE.md` — guidance for Claude Code sessions working in this repo.

Fields extracted per event: `EventID`, `UtcTime`, `Image`, `CommandLine`, `User`,
`IntegrityLevel`, `ParentImage`, `ParentCommandLine`, `Computer`, `Hashes`.

## How to use it

```
python parser.py <path-to-sysmon-xml> [options]
```

Options:
- `-i, --image SUBSTRING` — only include events whose `Image` contains SUBSTRING (case-insensitive)
- `-u, --user USER` — only include events whose `User` matches USER exactly (case-insensitive)
- `-c, --commandline SUBSTRING` — only include events whose `CommandLine` contains SUBSTRING (case-insensitive)
- `--integrity-level {High,Medium,Low,System}` — only include events with this exact IntegrityLevel
- `-h, --help` — show usage

Multiple filters combine with **AND** (an event must match all of them).

Examples:
```
python parser.py samples/event1.xml
python parser.py samples/multi_events.xml --integrity-level High
python parser.py samples/multi_events.xml --image powershell --integrity-level Medium
python parser.py samples/multi_events.xml --commandline enc
```

Output shape:
- Single-`<Event>` file: prints one JSON object, or `null` if it doesn't match the filters.
- `<Events>` file: always prints a JSON array (0, 1, or many elements), even when only one
  event matches — so consuming code never has to type-check the result.

Note on this machine: the `python` command may resolve to a non-functional Windows Store alias.
The real interpreter (installed via `winget install Python.Python.3.12`) lives at
`C:\Users\Jacqu\AppData\Local\Programs\Python\Python312\python.exe`. If plain `python` doesn't
work, use the full path, or restart the shell so it picks up the updated PATH.

## What's left to do

- **Next planned step: unit tests for the filter logic.** No automated test suite exists yet —
  all verification so far has been manual, ad hoc runs against the three sample files. Add a
  `pytest`-based suite covering `matches_filters` and `apply_filters` directly (case-insensitivity
  for Image/User/CommandLine, AND-combining across multiple filters, `None`-field handling, and
  the single-object-vs-array output shape rules), plus end-to-end CLI invocations.
- Only handles Event ID 1 (Process Creation). Other Sysmon event types (network connections,
  file creation, registry events, etc.) aren't parsed.
- Only accepts XML input. Raw `.evtx` binary logs need to be converted to XML first (e.g. via
  `wevtutil` or `Get-WinEvent`/`ConvertTo-Xml` on Windows) before this tool can read them.
- No `--commandline`-style OR/regex matching — filters are single-substring/exact-match only.
  If more complex queries are needed (e.g. matching several unrelated patterns at once), the
  current AND-only filter model would need to be extended.
- Sample data is synthetic (hand-authored), not pulled from a real Sysmon deployment — worth
  validating against real-world exported logs before relying on this for actual triage.

## Decisions we made and why

- **stdlib-only (`xml.etree.ElementTree`), no external XML library** — keeps the tool
  dependency-free and simple for a small single-file script.
- **Namespace-stripping helper (`strip_ns`)** — Sysmon XML declares a default namespace
  (`http://schemas.microsoft.com/win/2004/08/events/event`), which `ElementTree` prefixes onto
  every tag. Stripping it keeps the field-matching code readable (`"EventID"` instead of
  `"{http://schemas...}EventID"`).
- **Single-event vs multi-event output shape** — a lone `<Event>` root returns a JSON object;
  an `<Events>` root returns a JSON array, even for exactly one match. This was a deliberate
  choice so that any code consuming an `Events`-rooted file's output never has to guess whether
  it got an object or an array back.
- **Filter case sensitivity** — `Image` and `CommandLine` filters are case-insensitive substring
  matches (paths/commands vary in case on Windows); `User` is a case-insensitive *exact* match
  (Windows `domain\user` accounts are case-insensitive in practice, so `DESKTOP\jldp37` and
  `desktop\JLDP37` are treated as the same account).
- **Filters combine with AND, not OR** — matches standard, least-surprising CLI behavior
  (similar to chaining multiple `grep` conditions); an event must satisfy every filter passed.
- **`None`-safe filtering** — if a field is missing (`None`) on an event, an active filter on
  that field simply never matches, rather than raising an exception.
- **`null` instead of an error on zero matches** — for a single-event file, "no match" is treated
  as a valid, successful query outcome (`null`, exit code 0), not an error. Errors are reserved
  for genuinely broken input (malformed XML, missing file), both of which exit 1 with a message
  on stderr.
- **Switched from manual `sys.argv` parsing to `argparse`** when adding filters, since hand-rolling
  4+ optional flags isn't worth maintaining. Accepted tradeoff: argparse's usage/error text and
  exit code (2) for bad arguments differ from the original hand-rolled version (which used exit 1)
  — only successful-run output was required to stay backward compatible, and that was verified.
