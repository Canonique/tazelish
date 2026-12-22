<!-- SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co> -->
<!-- SPDX-License-Identifier: MIT -->

# Output formats and exit codes

`--message-format` chooses `rich-stdio` (the default), `script-friendly-stdio` or `jsonl`.

In the first two, results go to standard output and warnings and errors to standard error. In `jsonl`, every message
is one JSON object per line on standard output, with a `kind` of `info`, `success`, `warning`, `error`, `progress`,
`debug` or `result`.

The exit code is 0 on success, 1 on an execution failure and 2 on a usage error. The `tazel` proxy returns Tazel's own
exit code once Tazel has started.

## Details

`-q` keeps warnings, errors and results only. `-V` adds debug messages. `--color always` and `--progress always` are
rejected outside `rich-stdio`. `tazelish doc` always prints plain Markdown.
