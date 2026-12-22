<!-- SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co> -->
<!-- SPDX-License-Identifier: MIT -->

# Automatic installation

When the selected Tazel is not installed, the `tazel` proxy installs it for the user and then runs it.

The download is verified like any installation; see [security](security.md). All messages of Tazelish go to standard
error, so the standard output of Tazel stays clean.

Set `TAZELISH_AUTO_INSTALL` to `0` or `false` to turn this off. `1`, `true` or an unset variable keep it on. Any other
value is an error on every `tazel` invocation, even when nothing needs to be installed.

## Details

The installation takes the same lock as `tazelish install`, so parallel invocations download once. An interruption
before the new version directory is published removes the partial download and the staging directory and leaves
everything else as it was; after that point the installation is kept and Tazel is not started.

A version directory whose `bin/tazel` cannot be run is corrupt. It is reported and never overwritten; repair it with
`tazelish remove <version>` and `tazelish install <version>`.
