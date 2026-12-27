<!-- SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co> -->
<!-- SPDX-License-Identifier: MIT -->

# Contributing to Tazelish

The [shared guide](https://github.com/Canonique/.github/blob/main/CONTRIBUTING.md) of all Canonique repositories applies here too.
This page adds what is particular to Tazelish.

## License

By contributing, you confirm that you have the right to submit your contribution, and you agree that it is licensed under
the repository's license, [MIT](LICENSE.txt).

## C++ style

The C++ code follows the
[Canonique CoreCXX Coding Standards](https://github.com/Canonique/coding-standards) for **C++17**.
`.clang-format`, `.clang-tidy` and the warning options in `Build/defs.bzl` come from revision `97dc314`;
they enforce what they can and review covers the rest. Deviations of this project are listed below.

### Deviations

- Tests live under `Tests/<Component>/`, not next to the component they test, so that one Bazel package
  tree holds everything that may use test keys and test-only code.
- `Sources/Output/Table.cpp` is compiled with exceptions because tabulate throws. No exception crosses
  its interface.
- Tests are compiled with exceptions because Catch3 reports a failed assertion by throwing.
