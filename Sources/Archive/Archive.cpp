// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <algorithm>
#include <archive.h>
#include <archive_entry.h>
#include <fmt/format.h>
#include <optional>
#include <vector>

#if !defined(_WIN32)
#    include <locale.h>
#    if defined(__APPLE__)
#        include <xlocale.h>
#    endif
#endif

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

#if !defined(_WIN32)
        /// Gives this thread a UTF-8 locale while it lives. libarchive converts
        /// the UTF-8 names of pax and ZIP entries to the locale's character
        /// set, and the "C" locale of the program has only ASCII. A system
        /// without such a locale keeps refusing names beyond ASCII.
        class Utf8Names
        {
        public:
            Utf8Names()
            {
                for (const char *name : { "C.UTF-8", "UTF-8", "en_US.UTF-8" })
                {
                    locale_ = newlocale(LC_CTYPE_MASK, name, locale_t{});
                    if (locale_ != locale_t{})
                    {
                        previous_ = uselocale(locale_);
                        return;
                    }
                }
            }
            ~Utf8Names()
            {
                if (locale_ != locale_t{})
                {
                    uselocale(previous_);
                    freelocale(locale_);
                }
            }
            Utf8Names(const Utf8Names &) = delete;
            Utf8Names &
            operator=(const Utf8Names &) = delete;

        private:
            locale_t locale_ = locale_t{};
            locale_t previous_ = locale_t{};
        };
#endif

        std::string
        ReadError(archive *handle)
        {
            const char *text = archive_error_string(handle);
            return text != nullptr ? text : "unknown error";
        }

        /// The entry's name as UTF-8; std::nullopt when it has none that can
        /// be given so.
        std::optional<std::string>
        EntryName(archive_entry *entry)
        {
#if defined(_WIN32)
            const char *name = archive_entry_pathname_utf8(entry);
#else
            const char *name = archive_entry_pathname(entry);
#endif
            return name != nullptr ? std::optional<std::string>(name)
                                   : std::nullopt;
        }

        /// Whether the ZIP entry just read is stored or deflated. libarchive
        /// names the method in the format name, as in "ZIP 2.0 (deflation)".
        bool
        IsAcceptedZipMethod(archive *handle)
        {
            const char *name = archive_format_name(handle);
            const std::string_view format = name != nullptr ? name : "";
            return EndsWith(format, " (uncompressed)")
                   || EndsWith(format, " (deflation)");
        }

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
                            PathText(path.lexically_relative(root))));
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

    Status
    CheckWindowsName(std::string_view relative)
    {
        for (const auto component : Split(relative, '/'))
        {
            if (component.find_first_of("<>\"|?*") != std::string_view::npos
                || EndsWith(component, ".") || EndsWith(component, " "))
            {
                return Unsafe(fmt::format(
                    "the archive entry '{}' is not a file name on Windows",
                    relative));
            }
            // Devices, whatever the directory and whatever follows a dot.
            std::string base = ToLowerAscii(
                component.substr(0, component.find_first_of('.')));
            while (!base.empty() && base.back() == ' ')
            {
                base.pop_back();
            }
            const std::string_view port = std::string_view(base).substr(
                std::min<std::size_t>(base.size(), 3));
            const bool numbered
                = (StartsWith(base, "com") || StartsWith(base, "lpt"))
                  && ((port.size() == 1 && port[0] >= '0' && port[0] <= '9')
                      // Superscript one, two and three.
                      || port == "\xc2\xb9" || port == "\xc2\xb2"
                      || port == "\xc2\xb3");
            if (numbered || base == "con" || base == "prn" || base == "aux"
                || base == "nul" || base == "conin$" || base == "conout$")
            {
                return Unsafe(
                    fmt::format("the archive entry '{}' names a Windows device",
                                relative));
            }
        }
        return {};
    }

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

    namespace
    {
        /// Writes the entries of the package below `root`, which exists and is
        /// empty. What it has written by the time it fails is the caller's to
        /// remove, once no file is open any more.
        Status
        Unpack(const fs::path &archivePath,
               const fs::path &root,
               std::string_view topLevel,
               PackageFormat format,
               const ExtractionLimits &limits)
        {
#if !defined(_WIN32)
            const Utf8Names utf8Names;
#endif
            ReadArchive reader;
            if (format == PackageFormat::kZip)
            {
                // By the central directory only, not by what the file happens
                // to hold before it.
                archive_read_support_format_zip_seekable(reader.handle);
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
                return Fail(Diag::kArchiveFailure,
                            fmt::format("could not open the package: {}",
                                        ReadError(reader.handle)));
            }
            // The filter is chosen by the content: a plain or twice compressed
            // TAR file is not a package.
            if (format == PackageFormat::kTarXz
                && (archive_filter_count(reader.handle) != 2
                    || archive_filter_code(reader.handle, 0)
                           != ARCHIVE_FILTER_XZ))
            {
                return Fail(Diag::kArchiveFailure,
                            "could not open the package: it is not "
                            "compressed once with XZ");
            }
            WriteDisk writer;
            // Tazelish validates every name itself; libarchive's own checks are
            // kept as a second line of defense for links and '..' (absolute
            // paths are produced below, so its absolute-path check cannot be
            // used).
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
                    return Fail(Diag::kInterrupted,
                                "interrupted during extraction");
                }
                const int next
                    = archive_read_next_header(reader.handle, &entry);
                if (next == ARCHIVE_EOF)
                {
                    break;
                }
                if (next != ARCHIVE_OK)
                {
                    return Fail(Diag::kArchiveFailure,
                                fmt::format("could not read the package: {}",
                                            ReadError(reader.handle)));
                }
                if (++entries > limits.maximumEntries)
                {
                    return Unsafe("the package has too many entries");
                }
                const auto rawName = EntryName(entry);
                if (!rawName)
                {
                    return Unsafe("an archive entry has no name");
                }
                const std::string &name = *rawName;
                auto relative = CheckEntryName(name, topLevel);
                if (!relative)
                {
                    return Fail(relative.error());
                }
                sawTopLevel = true;
                if (format == PackageFormat::kZip)
                {
                    if (auto checked = CheckWindowsName(*relative);
                        !relative->empty() && !checked)
                    {
                        return checked;
                    }
                    if (!IsAcceptedZipMethod(reader.handle)
                        || archive_entry_is_encrypted(entry) != 0)
                    {
                        return Unsafe(fmt::format(
                            "the archive entry '{}' is encrypted or compressed "
                            "with another method than deflate",
                            name));
                    }
                }
                if (archive_entry_hardlink(entry) != nullptr)
                {
                    return Unsafe(
                        fmt::format("the archive entry '{}' is a hard link; "
                                    "packages must not contain hard "
                                    "links",
                                    name));
                }
                const auto type = archive_entry_filetype(entry);
                if (type == AE_IFLNK)
                {
                    // ZIP is the format of Windows packages, and Windows has no
                    // symbolic links that any user may create (Architecture.md
                    // §10).
#if defined(_WIN32)
                    const bool linksAllowed = false;
#else
                    const bool linksAllowed = format == PackageFormat::kTarXz;
#endif
                    if (!linksAllowed)
                    {
                        return Unsafe(fmt::format("the archive entry '{}' is a "
                                                  "symbolic link, which this "
                                                  "package cannot contain",
                                                  name));
                    }
                    const char *target = archive_entry_symlink(entry);
                    if (target == nullptr)
                    {
                        return Unsafe(
                            fmt::format("the symbolic link '{}' has no target",
                                        name));
                    }
                    if (auto checked = CheckSymlinkTarget(*relative, target);
                        !checked)
                    {
                        return checked;
                    }
                }
                else if (type != AE_IFREG && type != AE_IFDIR)
                {
                    return Unsafe(
                        fmt::format("the archive entry '{}' is not a file, "
                                    "directory or symbolic link",
                                    name));
                }
                if (relative->empty())
                {
                    if (type != AE_IFDIR)
                    {
                        return Fail(
                            Diag::kInvalidPackageLayout,
                            "the package's top-level entry is not a directory");
                    }
                    continue; // The top-level directory is the destination
                              // itself.
                }
                // The declared size only rejects early; the limit is enforced
                // on the bytes that are actually read, because a ZIP entry need
                // not declare its size.
                const std::int64_t declared = archive_entry_size(entry);
                if (declared < 0
                    || static_cast<std::uint64_t>(declared)
                           > limits.maximumTotalBytes - totalBytes)
                {
                    return Unsafe(
                        "the package expands beyond the allowed size");
                }
                const fs::path output = root / PathFromText(*relative);
#if defined(_WIN32)
                archive_entry_copy_pathname_w(entry, output.c_str());
#else
                archive_entry_set_pathname(entry, output.c_str());
#endif
                const auto permissions
                    = static_cast<unsigned>(archive_entry_perm(entry)) & 0777U;
                archive_entry_set_perm(
                    entry,
                    type == AE_IFDIR
                        ? 0755
                        : ((permissions & 0111U) != 0U ? 0755 : 0644));
                archive_entry_set_uid(entry, 0);
                archive_entry_set_gid(entry, 0);
                if (archive_write_header(writer.handle, entry) != ARCHIVE_OK)
                {
                    return Fail(Diag::kArchiveFailure,
                                fmt::format("could not extract '{}': {}",
                                            name,
                                            ReadError(writer.handle)));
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
                            return Fail(Diag::kArchiveFailure,
                                        fmt::format("could not read '{}': {}",
                                                    name,
                                                    ReadError(reader.handle)));
                        }
                        extent = std::max(extent,
                                          static_cast<std::uint64_t>(offset)
                                              + blockSize);
                        if (extent > limits.maximumTotalBytes - totalBytes)
                        {
                            return Unsafe(
                                "the package expands beyond the allowed size");
                        }
                        if (archive_write_data_block(writer.handle,
                                                     block,
                                                     blockSize,
                                                     offset)
                            != ARCHIVE_OK)
                        {
                            return Fail(Diag::kArchiveFailure,
                                        fmt::format("could not write '{}': {}",
                                                    name,
                                                    ReadError(writer.handle)));
                        }
                    }
                    totalBytes
                        += std::max(extent,
                                    static_cast<std::uint64_t>(declared));
                }
                if (archive_write_finish_entry(writer.handle) != ARCHIVE_OK)
                {
                    return Fail(Diag::kArchiveFailure,
                                fmt::format("could not finish '{}': {}",
                                            name,
                                            ReadError(writer.handle)));
                }
            }
            if (!sawTopLevel)
            {
                return Fail(Diag::kInvalidPackageLayout,
                            "the package is empty");
            }
            if (archive_write_close(writer.handle) != ARCHIVE_OK)
            {
                return Fail(Diag::kArchiveFailure,
                            fmt::format("could not finish the package: {}",
                                        ReadError(writer.handle)));
            }
            return CheckExtractedTree(root);
        }
    } // namespace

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
                            PathText(destination)));
        }
        if (auto created = CreateDirectories(destination, false); !created)
        {
            return created;
        }
        // libarchive's symlink check inspects every component of the path, so
        // links above the destination (such as a linked home directory) are
        // resolved first.
        std::error_code canonicalError;
        const fs::path root = fs::canonical(destination, canonicalError);
        if (canonicalError)
        {
            std::error_code ignored;
            fs::remove(destination, ignored);
            return Fail(FilesystemFailure("could not resolve",
                                          destination,
                                          canonicalError));
        }

        Status unpacked = Unpack(archivePath, root, topLevel, format, limits);
        if (!unpacked)
        {
            std::error_code ignored;
            fs::remove_all(destination, ignored);
        }
        return unpacked;
    }

} // namespace Canonique::Tazelish
