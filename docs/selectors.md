<!-- SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co> -->
<!-- SPDX-License-Identifier: MIT -->

# Versions and selectors

A version is `MAJOR.MINOR.PATCH`, optionally followed by `-alpha.N`, `-beta.N` or `-rc.N`. A selector is one of
`stable`, `rolling`, `lts`, `elts`, `alpha`, `beta` and `rc`, written in lowercase.

| Selector | Newest release of |
| --- | --- |
| `rolling`, `lts`, `elts` | that release channel |
| `stable` | the Rolling, LTS and ELTS channels together |
| `alpha`, `beta`, `rc` | that prerelease type only |

The stable selectors never pick a prerelease or a release that has reached end of life. A fixed version is never
replaced by another one; an end-of-life version can be requested and gives a warning.

The version of `tazel` comes from the first of: a leading `+<version>` argument, `TAZELISH_TAZEL_VERSION`,
`tazelish.txt` in the current directory or a parent, and the user's `config.txt`. See [scopes](scopes.md) and
[auto-install](auto-install.md).

## Details

`tazelish use <version>` writes `tazelish.txt`; `tazelish default <version>` writes `config.txt`. Both files hold one
version or selector. A present but invalid source is an error and is never skipped in favor of a lower one.

A selector that was installed is recorded in `selectors.json`. While it is recorded, the proxy runs that version
without any network request. `tazelish update` advances the records; `tazelish remove` leaves them.
