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

    /// `options` are libarchive's, such as "zip:compression=store".
    void
    WritePackage(const fs::path &path,
                 const std::vector<Entry> &entries,
                 PackageFormat format = PackageFormat::kTarXz,
                 const std::string &options = {});
    std::string
    PackageBytes(const std::vector<Entry> &entries,
                 PackageFormat format = PackageFormat::kTarXz,
                 const std::string &options = {});
    /// A TAR archive that is not compressed.
    std::string
    TarBytes(const std::vector<Entry> &entries);

    /// The integrity check of an XZ stream.
    enum class XzCheck : std::uint8_t
    {
        kNone,
        kCrc32,
        kCrc64,
        kSha256,
    };
    /// `data` as one XZ stream (LZMA2).
    std::string
    XzBytes(const std::string &data, XzCheck check = XzCheck::kCrc64);

    /// A Tazel package whose bin/tazel names its version, prints its arguments
    /// and exits with $FAKE_TAZEL_EXIT (FakeTazel.cpp). TAR.XZ, or ZIP with
    /// `format`.
    std::string
    TazelPackage(const std::string &directory,
                 const std::string &version,
                 PackageFormat format = PackageFormat::kTarXz);

} // namespace Canonique::Tazelish::Testing
