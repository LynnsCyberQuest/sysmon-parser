# sysmon-parser

A Python CLI tool that parses Sysmon Event ID 1 (Process Creation) XML logs and prints the
extracted fields as JSON.

Fields extracted per event: `EventID`, `UtcTime`, `Image`, `CommandLine`, `User`,
`IntegrityLevel`, `ParentImage`, `ParentCommandLine`, `Computer`, `Hashes`.

## Requirements

- Python 3.x (standard library only — no external dependencies, no `requirements.txt` needed)

## Setup

Clone the repo and you're ready to go — there's nothing to install.

```
git clone https://github.com/LynnsCyberQuest/sysmon-parser.git
cd sysmon-parser
python parser.py --help
```

If `python` doesn't resolve on Windows (e.g. it opens the Microsoft Store instead of running),
either install Python from [python.org](https://www.python.org/) or via
`winget install Python.Python.3.12`, then use the interpreter's full path if `python` still
doesn't work after a shell restart, e.g.:

```
C:\Users\<you>\AppData\Local\Programs\Python\Python312\python.exe parser.py --help
```

## Usage

```
python parser.py <path-to-sysmon-xml> [options]
```

The input file can have either:
- a single `<Event>` root (one process-creation event), or
- an `<Events>` root wrapping multiple `<Event>` elements

### Options

| Flag | Description |
|---|---|
| `-i, --image SUBSTRING` | Only include events whose `Image` contains SUBSTRING (case-insensitive) |
| `-u, --user USER` | Only include events whose `User` matches USER exactly (case-insensitive) |
| `-c, --commandline SUBSTRING` | Only include events whose `CommandLine` contains SUBSTRING (case-insensitive) |
| `--integrity-level {High,Medium,Low,System}` | Only include events with this exact `IntegrityLevel` |
| `-h, --help` | Show usage |

Multiple filters combine with **AND** — an event must match all filters passed.

### Examples

```
# Parse a single-event file
python parser.py samples/event1.xml

# Parse a multi-event file
python parser.py samples/multi_events.xml

# Only show High-integrity process creations
python parser.py samples/multi_events.xml --integrity-level High

# Combine filters
python parser.py samples/multi_events.xml --image powershell --integrity-level Medium

# Look for encoded PowerShell commands
python parser.py samples/multi_events.xml --commandline enc
```

### Output

- A single-`<Event>` file prints one JSON object, or `null` if it doesn't match the filters.
- An `<Events>` file always prints a JSON array (0, 1, or many elements), even when only one
  event matches.

Malformed XML or a missing file print an error to stderr and exit with status 1.

## Sample files

- `samples/event1.xml` — single `whoami.exe` process creation (parent `cmd.exe`)
- `samples/multi_events.xml` — 3 chained process creations (`whoami.exe`, `powershell.exe`,
  `net.exe`) with mixed integrity levels, useful for exercising filters
- `samples/malformed.xml` — deliberately broken XML, for testing error handling

See `HANDOFF.md` for the design decisions behind this tool and known limitations.
