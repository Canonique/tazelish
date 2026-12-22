// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <archive.h>
#include <archive_entry.h>
#include <fmt/format.h>
#include <vector>

#include "Canonique/Archive/Archive.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        tl::unexpected<Error>
        Unsafe(std::string message)
        {
            return Fail(Diag::kUnsafeArchiveEntry, std::move(message));
        }

        struct ReadArchive
        {
            archive *handle = archive_read_new();
            ~ReadArchive()
            {
                archive_read_free(handle);
            }
        };

        struct WriteDisk
        {
            archive *handle = archive_write_disk_new();
            ~WriteDisk()
            {
                archive_write_free(handle);
            }
        };

        /// A lexical check cannot see that one link walks through another ("a
        /// -> b/.." where "b -> .."), so every link is resolved on disk once
        /// all entries exist. It also makes the directory modes independent of
        /// the umask.
        Status
        CheckExtractedTree(const fs::path &root)
        {
            std::error_code error;
            fs::recursive_directory_iterator iterator(root, error);
            for (const auto end = fs::recursive_directory_iterator();
                 !error && iterator != end;
                 iterator.increment(error))
            {
                const fs::path &path = iterator->path();
                const auto status = fs::symlink_status(path, error);
                if (error)
                {
                    break;
                }
                if (fs::is_symlink(status))
                {
                    std::error_code unresolved;
                    const fs::path resolved = fs::canonical(path, unresolved);
                    const fs::path relative
                        = unresolved ? fs::path()
                                     : resolved.lexically_relative(root);
                    if (relative.empty() || *relative.begin() == "..")
                    {
                        return Unsafe(fmt::format(
                            "the symbolic link '{}' does not resolve to "
                            "something inside the package",
                            path.lexically_relative(root).string()));
                    }
                }
                else if (fs::is_directory(status))
                {
                    fs::permissions(path,
                                    fs::perms::owner_all | fs::perms::group_read
                                        | fs::perms::group_exec
                                        | fs::perms::others_read
                                        | fs::perms::others_exec,
                                    error);
                    // The next increment would reset the error.
                    if (error)
                    {
                        break;
                    }
                }
            }
            if (error)
            {
                return Fail(
                    FilesystemFailure("could not inspect the extracted package",
                                      root,
                                      error,
                                      Diag::kArchiveFailure));
            }
            return {};
        }
    } // namespace

    Result<std::string>
    CheckEntryName(std::string_view name, std::string_view topLevel)
    {
        if (name.empty() || name.front() == '/')
        {
            return Unsafe(fmt::format(
                "the archive entry '{}' has an absolute or empty path",
                name));
        }
        for (const char c : name)
        {
            const auto byte = static_cast<unsigned char>(c);
            if (c == '\\' || c == ':' || byte < 0x20 || byte == 0x7f)
            {
                return Unsafe(fmt::format(
                    "the archive entry '{}' contains a forbidden character",
                    name));
            }
        }
        std::string_view trimmed = name;
        while (!trimmed.empty() && trimmed.back() == '/')
        {
            trimmed.remove_suffix(1); // Directory entries end with '/'.
        }
        const auto components = Split(trimmed, '/');
        for (const auto component : components)
        {
            if (component.empty() || component == "." || component == "..")
            {
                return Unsafe(fmt::format("the archive entry '{}' has an "
                                          "empty, '.' or '..' component",
                                          name));
            }
        }
        if (components.front() != topLevel)
        {
            return Fail(Diag::kInvalidPackageLayout,
                        fmt::format("the archive entry '{}' is outside the "
                                    "top-level directory '{}'",
                                    name,
                                    topLevel));
        }
        std::string relative;
        for (std::size_t i = 1; i < components.size(); ++i)
        {
            if (!relative.empty())
            {
                relative += '/';
            }
            relative += components[i];
        }
        return relative;
    }

    Status
    CheckSymlinkTarget(std::string_view entryRelative, std::string_view target)
    {
        const bool hasControl
            = std::any_of(target.begin(), target.end(), [](char c) {
                  const auto byte = static_cast<unsigned char>(c);
                  return byte < 0x20 || byte == 0x7f;
              });
        if (target.empty() || target.front() == '/'
            || target.find('\\') != std::string_view::npos
            || target.find(':') != std::string_view::npos || hasControl)
        {
            return Unsafe(fmt::format(
                "the symbolic link '{}' has an absolute or invalid target '{}'",
                entryRelative,
                target));
        }
        // Depth of the link's directory inside the package.
        auto parts = Split(entryRelative, '/');
        long depth = static_cast<long>(parts.size()) - 1;
        for (const auto component : Split(target, '/'))
        {
            if (component.empty() || component == ".")
            {
                continue;
            }
            if (component == "..")
            {
                if (--depth < 0)
                {
                    return Unsafe(fmt::format("the symbolic link '{}' points "
                                              "outside the package ('{}')",
                                              entryRelative,
                                              target));
                }
            }
            else
            {
                ++depth;
            }
        }
        return {};
    }

    Status
    ExtractPackage(const fs::path &archivePath,
                   const fs::path &destination,
                   std::string_view topLevel,
                   PackageFormat format,
                   const ExtractionLimits &limits)
    {
        if (PathExists(destination))
        {
            return Fail(
                Diag::kArchiveFailure,
                fmt::format("the extraction directory {} already exists",
                            destination.string()));
        }
        if (auto created = CreateDirectories(destination, false); !created)
        {
            return created;
        }
        const auto cleanup = [&](Status status) -> Status {
            if (!status)
            {
                std::error_code ignored;
                fs::remove_all(destination, ignored);
            }
            return status;
        };

        // libarchive's symlink check inspects every component of the path, so
        // links above the destination (such as a linked home directory) are
        // resolved first.
        std::error_code canonicalError;
        const fs::path root = fs::canonical(destination, canonicalError);
        if (canonicalError)
        {
            return cleanup(Fail(FilesystemFailure("could not resolve",
                                                  destination,
                                                  canonicalError)));
        }

        ReadArchive reader;
        if (format == PackageFormat::kZip)
        {
            archive_read_support_format_zip(reader.handle);
        }
        else
        {
            archive_read_support_filter_xz(reader.handle);
            archive_read_support_format_tar(reader.handle);
        }
#if defined(_WIN32)
        if (archive_read_open_filename_w(reader.handle,
                                         archivePath.c_str(),
                                         1U << 16U)
            != ARCHIVE_OK)
#else
        if (archive_read_open_filename(reader.handle,
                                       archivePath.c_str(),
                                       1U << 16U)
            != ARCHIVE_OK)
#endif
        {
            return cleanup(
                Fail(Diag::kArchiveFailure,
                     fmt::format("could not open the package: {}",
                                 archive_error_string(reader.handle))));
        }
        WriteDisk writer;
        // Tazelish validates every name itself; libarchive's own checks are
        // kept as a second line of defense for links and '..' (absolute paths
        // are produced below, so its absolute-path check cannot be used).
        archive_write_disk_set_options(writer.handle,
                                       ARCHIVE_EXTRACT_TIME
                                           | ARCHIVE_EXTRACT_PERM
                                           | ARCHIVE_EXTRACT_SECURE_SYMLINKS
                                           | ARCHIVE_EXTRACT_SECURE_NODOTDOT
                                           | ARCHIVE_EXTRACT_NO_OVERWRITE);

        std::uint64_t entries = 0;
        std::uint64_t totalBytes = 0;
        bool sawTopLevel = false;
        archive_entry *entry = nullptr;
        for (;;)
        {
            if (CancellationRequested())
            {
                return cleanup(
                    Fail(Diag::kInterrupted, "interrupted during extraction"));
            }
            const int next = archive_read_next_header(reader.handle, &entry);
            if (next == ARCHIVE_EOF)
            {
                break;
            }
            if (next != ARCHIVE_OK)
            {
                return cleanup(
                    Fail(Diag::kArchiveFailure,
                         fmt::format("could not read the package: {}",
                                     archive_error_string(reader.handle))));
            }
            if (++entries > limits.maximumEntries)
            {
                return cleanup(Unsafe("the package has too many entries"));
            }
            const char *rawName = archive_entry_pathname(entry);
            if (rawName == nullptr)
            {
                return cleanup(Unsafe("an archive entry has no name"));
            }
            const std::string name = rawName;
            auto relative = CheckEntryName(name, topLevel);
            if (!relative)
            {
                return cleanup(Fail(relative.error()));
            }
            sawTopLevel = true;
            if (archive_entry_hardlink(entry) != nullptr)
            {
                return cleanup(
                    Unsafe(fmt::format("the archive entry '{}' is a hard link; "
                                       "packages must not contain hard "
                                       "links",
                                       name)));
            }
            const auto type = archive_entry_filetype(entry);
            if (type == AE_IFLNK)
            {
                const char *target = archive_entry_symlink(entry);
                if (target == nullptr)
                {
                    return cleanup(Unsafe(
                        fmt::format("the symbolic link '{}' has no target",
                                    name)));
                }
                if (auto checked = CheckSymlinkTarget(*relative, target);
                    !checked)
                {
                    return cleanup(checked);
                }
            }
            else if (type != AE_IFREG && type != AE_IFDIR)
            {
                return cleanup(
                    Unsafe(fmt::format("the archive entry '{}' is not a file, "
                                       "directory or symbolic link",
                                       name)));
            }
            if (relative->empty())
            {
                if (type != AE_IFDIR)
                {
                    return cleanup(Fail(
                        Diag::kInvalidPackageLayout,
                        "the package's top-level entry is not a directory"));
                }
                continue; // The top-level directory is the destination itself.
            }
            // The declared size only rejects early; the limit is enforced on
            // the bytes that are actually read, because a ZIP entry need not
            // declare its size.
            const std::int64_t declared = archive_entry_size(entry);
            if (declared < 0
                || static_cast<std::uint64_t>(declared)
                       > limits.maximumTotalBytes - totalBytes)
            {
                return cleanup(
                    Unsafe("the package expands beyond the allowed size"));
            }
            const fs::path output = root / fs::u8path(*relative);
            archive_entry_set_pathname(entry, output.string().c_str());
            const auto permissions
                = static_cast<unsigned>(archive_entry_perm(entry)) & 0777U;
            archive_entry_set_perm(
                entry,
                type == AE_IFDIR ? 0755
                                 : ((permissions & 0111U) != 0U ? 0755 : 0644));
            archive_entry_set_uid(entry, 0);
            archive_entry_set_gid(entry, 0);
            if (archive_write_header(writer.handle, entry) != ARCHIVE_OK)
            {
                return cleanup(
                    Fail(Diag::kArchiveFailure,
                         fmt::format("could not extract '{}': {}",
                                     name,
                                     archive_error_string(writer.handle))));
            }
            if (type == AE_IFREG)
            {
                std::uint64_t extent = 0;
                const void *block = nullptr;
                std::size_t blockSize = 0;
                la_int64_t offset = 0;
                for (;;)
                {
                    const int read = archive_read_data_block(reader.handle,
                                                             &block,
                                                             &blockSize,
                                                             &offset);
                    if (read == ARCHIVE_EOF)
                    {
                        break;
                    }
                    if (read != ARCHIVE_OK)
                    {
                        return cleanup(Fail(
                            Diag::kArchiveFailure,
                            fmt::format("could not read '{}': {}",
                                        name,
                                        archive_error_string(reader.handle))));
                    }
                    extent = std::max(extent,
                                      static_cast<std::uint64_t>(offset)
                                          + blockSize);
                    if (extent > limits.maximumTotalBytes - totalBytes)
                    {
                        return cleanup(Unsafe(
                            "the package expands beyond the allowed size"));
                    }
                    if (archive_write_data_block(writer.handle,
                                                 block,
                                                 blockSize,
                                                 offset)
                        != ARCHIVE_OK)
                    {
                        return cleanup(Fail(
                            Diag::kArchiveFailure,
                            fmt::format("could not write '{}': {}",
                                        name,
                                        archive_error_string(writer.handle))));
                    }
                }
                totalBytes
                    += std::max(extent, static_cast<std::uint64_t>(declared));
            }
            if (archive_write_finish_entry(writer.handle) != ARCHIVE_OK)
            {
                return cleanup(
                    Fail(Diag::kArchiveFailure,
                         fmt::format("could not finish '{}': {}",
                                     name,
                                     archive_error_string(writer.handle))));
            }
        }
        if (!sawTopLevel)
        {
            return cleanup(
                Fail(Diag::kInvalidPackageLayout, "the package is empty"));
        }
        if (archive_write_close(writer.handle) != ARCHIVE_OK)
        {
            return cleanup(
                Fail(Diag::kArchiveFailure,
                     fmt::format("could not finish the package: {}",
                                 archive_error_string(writer.handle))));
        }
        return cleanup(CheckExtractedTree(root));
    }

} // namespace Canonique::Tazelish
