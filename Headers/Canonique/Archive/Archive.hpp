// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <string>
#include <string_view>

#include "Canonique/Error/Error.hpp"
#include "Canonique/Platform/Platform.hpp"

namespace Canonique::Tazelish
{
    /// Linux and macOS packages are TAR.XZ, Windows packages ZIP
    /// (Architecture.md §10). TAR.XZ is a TAR archive compressed once with XZ
    /// (LZMA2); ZIP entries are stored or deflated, not encrypted.
    enum class PackageFormat : std::uint8_t
    {
        kTarXz,
        kZip,
    };

    struct ExtractionLimits
    {
        std::uint64_t maximumEntries = 200000;
        std::uint64_t maximumTotalBytes = 4ULL << 30U;
    };

    /// Checks one archive entry name: relative, '/'-separated, no empty, '.' or
    /// '..' components, no backslashes, colons or control characters, and
    /// inside `topLevel/`. Returns the path below the top-level directory (""
    /// for the top-level directory itself).
    Result<std::string>
    CheckEntryName(std::string_view name, std::string_view topLevel);
    /// Checks that a path below the top-level directory names a file on
    /// Windows: none of `<>"|?*`, no component ending with a dot or a space,
    /// no device name such as CON or COM1.
    Status
    CheckWindowsName(std::string_view relative);
    /// Checks a symbolic link target relative to the entry's directory: it must
    /// stay inside the package.
    Status
    CheckSymlinkTarget(std::string_view entryRelative, std::string_view target);

    /// Extracts a package into `destination` (which must not exist yet). The
    /// archive must consist of a single top-level directory named `topLevel`;
    /// its contents become the contents of `destination`. Absolute paths, '..',
    /// hard links, device files, FIFOs and symbolic links that do not resolve
    /// to something inside the package are rejected (E5002); a ZIP package,
    /// and on Windows any package, has no symbolic links at all. (libarchive
    /// reads a FIFO of a ZIP file as a plain file.) ZIP entry
    /// names must be file names on Windows. Permissions are limited to
    /// 0755/0644 without set-ID bits. On failure the partial destination is
    /// removed.
    Status
    ExtractPackage(const fs::path &archive,
                   const fs::path &destination,
                   std::string_view topLevel,
                   PackageFormat format = PackageFormat::kTarXz,
                   const ExtractionLimits &limits = {});

} // namespace Canonique::Tazelish
