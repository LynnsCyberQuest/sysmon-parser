# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project goal

Build a Python tool that parses Sysmon XML event logs and extracts key fields from
**Event ID 1 (Process Creation)** events, emitting them as JSON.

Fields to extract per event:
- `EventID`
- `UtcTime`
- `Image` (process path)
- `CommandLine`
- `User`
- `IntegrityLevel`
- `ParentImage`
- `ParentCommandLine`
- `Computer`
- `Hashes`

Output: JSON — a single object for one event, or a JSON array when parsing multiple events.

## Project status

No source files, package manifest, or build/test tooling exist yet, so there are no commands
to document and no architecture to describe. When code is added here, update this file with:

- The language/runtime and dependency manager actually used (e.g. stdlib `xml.etree`, `lxml`,
  Poetry/pip requirements)
- Commands to build, lint, and run tests (including running a single test)
- How Sysmon XML input is read (file/stdin) and parsed (element/namespace structure, how the
  `EventData` `Name`/`Value` pairs map to the fields above), and how JSON output is produced
- Any notable module boundaries if the parser grows beyond a single file
