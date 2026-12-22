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
