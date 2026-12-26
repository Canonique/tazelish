<!-- SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co> -->
<!-- SPDX-License-Identifier: MIT -->

# How downloads are verified

Metadata is signed with Ed25519 and ML-DSA-87. Both signatures must be valid; one is never enough.

The signed index names each version's manifest by SHA-256, the manifest is signed as well and names each package by
size and SHA-256, and a package is checked against both before it is extracted. Downloads use HTTPS with certificate
verification and only go to the storage host.

## Details

An expired index is rejected, and so is an index older than the last one accepted in the same state root. Archives
with absolute paths, `..`, hard links, device files or links that leave the package are refused. Installed versions
run without any network request.

Ed25519 and SHA-256 come from LibreSSL, ML-DSA-87 (FIPS 204, without a context string) from mldsa-native. HTTPS is
LibreSSL's libtls with TLS 1.2 or 1.3. What a server's certificate must chain to is the system's: the CA bundle of the
distribution on Linux, `/etc/ssl/cert.pem` on macOS, without what was added to a keychain only, and the ROOT store on
Windows. When there is none, no connection is made.
