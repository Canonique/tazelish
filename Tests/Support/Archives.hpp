// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "Canonique/Archive/Archive.hpp"
#include "Canonique/Platform/Platform.hpp"

namespace Canonique::Tazelish::Testing
{
    enum class EntryType : std::uint8_t
    {
        kFile,
        kDirectory,
        kSymlink,
        kHardLink,
        kFifo,
        kCharacterDevice,
    };

    /// One archive entry, written exactly as given, however hostile.
    struct Entry
    {
        std::string name;
        EntryType type = EntryType::kFile;
        /// The content of a file, or the target of a link.
        std::string content;
        unsigned mode = 0644;
    };

    Entry
    Directory(std::string name, unsigned mode = 0755);
    Entry
    File(std::string name, std::string content, unsigned mode = 0644);
    Entry
    Symlink(std::string name, std::string target);

    void
    WritePackage(const fs::path &path,
                 const std::vector<Entry> &entries,
                 PackageFormat format = PackageFormat::kTarXz);
    std::string
    PackageBytes(const std::vector<Entry> &entries,
                 PackageFormat format = PackageFormat::kTarXz);

    /// A Tazel package whose bin/tazel is a shell script that names its
    /// version, prints its arguments and exits with $FAKE_TAZEL_EXIT.
    std::string
    TazelPackage(const std::string &directory, const std::string &version);

} // namespace Canonique::Tazelish::Testing
