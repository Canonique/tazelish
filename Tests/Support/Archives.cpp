// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <archive.h>
#include <archive_entry.h>
#include <fmt/format.h>

#include "Tests/Support/Archives.hpp"
#include "Tests/Support/Check.hpp"
#include "Tests/Support/Files.hpp"

namespace Canonique::Tazelish::Testing
{
    Entry
    Directory(std::string name, unsigned mode)
    {
        return Entry{ std::move(name), EntryType::kDirectory, {}, mode };
    }

    Entry
    File(std::string name, std::string content, unsigned mode)
    {
        return Entry{ std::move(name),
                      EntryType::kFile,
                      std::move(content),
                      mode };
    }

    Entry
    Symlink(std::string name, std::string target)
    {
        return Entry{ std::move(name),
                      EntryType::kSymlink,
                      std::move(target),
                      0777 };
    }

    void
    WritePackage(const fs::path &path,
                 const std::vector<Entry> &entries,
                 PackageFormat format)
    {
        archive *writer = archive_write_new();
        if (format == PackageFormat::kZip)
        {
            Check(archive_write_set_format_zip(writer) == ARCHIVE_OK,
                  "zip format");
        }
        else
        {
            Check(archive_write_set_format_pax_restricted(writer) == ARCHIVE_OK,
                  "tar format");
            Check(archive_write_add_filter_xz(writer) == ARCHIVE_OK,
                  "xz filter");
        }
        Check(archive_write_open_filename(writer, path.c_str()) == ARCHIVE_OK,
              "could not create " + path.string());
        for (const auto &entry : entries)
        {
            archive_entry *header = archive_entry_new();
            archive_entry_set_pathname(header, entry.name.c_str());
            archive_entry_set_perm(header, static_cast<mode_t>(entry.mode));
            switch (entry.type)
            {
                case EntryType::kFile:
                    archive_entry_set_filetype(header, AE_IFREG);
                    archive_entry_set_size(
                        header,
                        static_cast<la_int64_t>(entry.content.size()));
                    break;
                case EntryType::kDirectory:
                    archive_entry_set_filetype(header, AE_IFDIR);
                    break;
                case EntryType::kSymlink:
                    archive_entry_set_filetype(header, AE_IFLNK);
                    archive_entry_set_symlink(header, entry.content.c_str());
                    break;
                case EntryType::kHardLink:
                    archive_entry_set_filetype(header, AE_IFREG);
                    archive_entry_set_hardlink(header, entry.content.c_str());
                    break;
                case EntryType::kFifo:
                    archive_entry_set_filetype(header, AE_IFIFO);
                    break;
                case EntryType::kCharacterDevice:
                    archive_entry_set_filetype(header, AE_IFCHR);
                    archive_entry_set_rdev(header, 0x0103);
                    break;
            }
            if (archive_write_header(writer, header) < ARCHIVE_WARN)
            {
                Die(fmt::format("could not add {}: {}",
                                entry.name,
                                archive_error_string(writer)));
            }
            if (entry.type == EntryType::kFile && !entry.content.empty())
            {
                Check(archive_write_data(writer,
                                         entry.content.data(),
                                         entry.content.size())
                          == static_cast<la_ssize_t>(entry.content.size()),
                      "could not write the content of " + entry.name);
            }
            archive_entry_free(header);
        }
        Check(archive_write_close(writer) == ARCHIVE_OK,
              "could not finish " + path.string());
        archive_write_free(writer);
    }

    std::string
    PackageBytes(const std::vector<Entry> &entries, PackageFormat format)
    {
        const TempDirectory directory;
        WritePackage(directory / "package", entries, format);
        return ReadText(directory / "package");
    }

    std::string
    TazelPackage(const std::string &directory, const std::string &version)
    {
        const std::string script = fmt::format(
            "#!/bin/sh\n"
            "echo \"tazel {}\"\n"
            "for argument in \"$@\"; do echo \"argument: $argument\"; done\n"
            "exit \"${{FAKE_TAZEL_EXIT:-0}}\"\n",
            version);
        return PackageBytes({ Directory(directory),
                              Directory(directory + "/bin"),
                              File(directory + "/bin/tazel", script, 0755),
                              File(directory + "/README", "fake\n") });
    }

} // namespace Canonique::Tazelish::Testing
