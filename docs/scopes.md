<!-- SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co> -->
<!-- SPDX-License-Identifier: MIT -->

# User and machine scope

Tazel is installed for one user by default, or for every user with `tazelish machine <command>`.

| | Linux and macOS | Windows |
| --- | --- | --- |
| User state | `$HOME/.tazelish/` | `%USERPROFILE%\.tazelish\` |
| Machine state | `/opt/Progmasoft/tazelish/` | `%ProgramData%\Progmasoft\Tazelish\` |

User installations and records win over machine ones. Changing the machine scope needs administrative privileges;
listing it does not.

**Windows has no machine scope yet.** `tazelish machine` fails there with `E0104`, and nothing below `%ProgramData%` is
read: ordinary users may create directories in it, so what lies there cannot be trusted before the installation sets
its access list.

## Details

A state root holds `downloads/` (packages named by their SHA-256), `tmp/`, `versions/`, `update-hash/` and
`selectors.json`; the user's also holds `config.txt`. See [selectors](selectors.md).
