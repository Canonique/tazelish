<!-- SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co> -->
<!-- SPDX-License-Identifier: MIT -->

# Tazelish

The version manager of [Tazel](https://github.com/Canonique/tazel), and the `tazel` command that starts the version a
project asks for.

**In development: there is no release yet.** A build from these sources embeds no signing key, so it verifies no
metadata and installs nothing.

- `tazelish install`, `remove`, `update` and `list` keep versions of Tazel side by side, for one user or for the machine.
- `tazelish use` chooses a version for a project, `tazelish default` for everything else: a number such as `0.7.0`, or a
  selector ([Selectors](docs/selectors.md)).
- `tazel` finds the version that holds in the current directory, installs it when that is allowed
  ([Automatic installation](docs/auto-install.md)), and becomes it. `tazel +0.7.0 build` takes another one once.

What it downloads counts only with a valid Ed25519 **and** a valid ML-DSA-87 signature; packages are checked by size and
SHA-256 ([Security](docs/security.md)).

## Building

Bazel and clang. [LibreSSL](https://www.libressl.org/) (TLS, Ed25519, SHA-256),
[mldsa-native](https://github.com/pq-code-package/mldsa-native) (ML-DSA-87 verification),
[libarchive](https://libarchive.org/) with [liblzma](https://tukaani.org/xz/) and [zlib](https://zlib.net/) (unpacking)
and the other libraries are built from pinned sources and linked into the program; none comes from the build host:

```text
bazel build //Applications/Tazelish:tazelish
bazel test //Tests/...
```

On macOS, Xcode's clang is used. On Windows, `clang-cl` of [LLVM](https://llvm.org/) with the headers and libraries of
Visual Studio, and the bash of Git for the build's scripts. It is tested on Linux x64 and Windows x64; CI also runs
the tests on macOS arm64, where they have not all passed yet. [CONTRIBUTING.md](CONTRIBUTING.md) says how the code is written.

## Security

Report a vulnerability through [GitHub's private reporting](https://github.com/Canonique/tazelish/security/advisories/new),
not in an issue. The private keys in `Tests/Fixtures/keys` are test keys and protect nothing.

## License

Tazelish is licensed under the [MIT License](LICENSE.txt), with the [Canonique Patent Grant](PATENTS.md).
`tazelish license` prints the licenses of the libraries in the program.

This product includes software developed by the OpenSSL Project for use in the OpenSSL Toolkit
(http://www.openssl.org/). This product includes cryptographic software written by Eric Young (eay@cryptsoft.com).
This product includes software written by Tim Hudson (tjh@cryptsoft.com).
