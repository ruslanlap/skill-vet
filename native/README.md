# Experimental native JSON scanner

`skill-vet-native` is a standalone, offline scanner. It neither executes skill
files nor contacts the network. The existing Python CLI, packaging, and checks
remain the supported path; this executable is opt-in and JSON-only.

From the repository root:

```sh
export CARGO_TARGET_DIR="$PWD/.git/native-target"
cargo build --locked --release --manifest-path native/Cargo.toml
"$CARGO_TARGET_DIR/release/skill-vet-native" --json examples/clean-skill
python3 native/check_parity.py "$CARGO_TARGET_DIR/release/skill-vet-native"
```

Once dependencies are cached, add `--offline` to build without network access.

Usage: `skill-vet-native --json [--fail-on SEVERITY] [--allowlist FILE] [PATH ...]`.
Without paths, it scans `.`. Exit `0` means no findings meet the threshold (default
`high`); `1` means at least one does. An incomplete scan, invalid invocation, or
unusable allowlist exits `2` with a diagnostic instead of a clean JSON result.

Only an explicitly supplied, independently trusted allowlist can suppress
findings. The native regex subset supports literals, classes/ranges, grouping,
alternation, anchors, `*`, `+`, `?`, and common whitespace/word/digit escapes.
It rejects lookaround, backreferences, inline flags, brace quantifiers, lazy or
possessive quantifiers, and other unsupported syntax; unlike Python, it also
rejects malformed entries rather than warning and continuing. Use Python if you
require its full allowlist dialect. Package-provided configs are never loaded
automatically. Do not treat a clean result as permission to execute a skill.

`rules.json` is the ordered snapshot of Python's built-in rules. If the original
rules change, regenerate it with `python3 native/check_parity.py --write-rules`,
review the regex dialect and behavior, and rerun the differential suite. It
compares parsed JSON and exit status; only inter-file directory traversal order
is ignored. Native acceptance tests use Linux and Python 3.14 / Unicode 16.0;
Unicode tables and edge-case path behavior can differ across Python versions.
