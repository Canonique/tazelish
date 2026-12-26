// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <archive.h>
#include <archive_entry.h>
#include <fmt/format.h>
#include <lzma.h>

#if !defined(_WIN32)
#    include <locale.h>
#    if defined(__APPLE__)
#        include <xlocale.h>
#    endif
#endif

#include "Canonique/Embed/Embedded.hpp"
#include "Canonique/Paths/Paths.hpp"
#include "Tests/Support/Archives.hpp"
#include "Tests/Support/Check.hpp"
#include "Tests/Support/Files.hpp"

namespace Canonique::Tazelish
{
    extern const EmbeddedFile kFakeTazel[];
} // namespace Canonique::Tazelish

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

    namespace
    {
        void
        Write(const fs::path &path,
              const std::vector<Entry> &entries,
              archive *writer)
        {
#if !defined(_WIN32)
            // The writer converts names from the locale's character set.
            locale_t utf8 = locale_t{};
            for (const char *name : { "C.UTF-8", "UTF-8", "en_US.UTF-8" })
            {
                if (utf8 == locale_t{})
                {
                    utf8 = newlocale(LC_CTYPE_MASK, name, locale_t{});
                }
            }
            Check(utf8 != locale_t{}, "no UTF-8 locale");
            const locale_t previous = uselocale(utf8);
#endif
#if defined(_WIN32)
            Check(archive_write_open_filename_w(writer, path.c_str())
                      == ARCHIVE_OK,
                  "could not create " + PathText(path));
#else
            Check(archive_write_open_filename(writer, path.c_str())
                      == ARCHIVE_OK,
                  "could not create " + PathText(path));
#endif
            for (const auto &entry : entries)
            {
                archive_entry *header = archive_entry_new();
                // UTF-8 whatever the system.
                archive_entry_set_pathname_utf8(header, entry.name.c_str());
                archive_entry_set_perm(header,
                                       static_cast<__LA_MODE_T>(entry.mode));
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
                        archive_entry_set_symlink(header,
                                                  entry.content.c_str());
                        break;
                    case EntryType::kHardLink:
                        archive_entry_set_filetype(header, AE_IFREG);
                        archive_entry_set_hardlink(header,
                                                   entry.content.c_str());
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
                  "could not finish " + PathText(path));
            archive_write_free(writer);
#if !defined(_WIN32)
            uselocale(previous);
            freelocale(utf8);
#endif
        }
    } // namespace

    void
    WritePackage(const fs::path &path,
                 const std::vector<Entry> &entries,
                 PackageFormat format,
                 const std::string &options)
    {
        archive *writer = archive_write_new();
        if (format == PackageFormat::kZip)
        {
            Check(archive_write_set_format_zip(writer) == ARCHIVE_OK,
                  "zip format");
#if defined(_WIN32)
            // Names are UTF-8 and flagged so. Elsewhere the writer sees that
            // from the UTF-8 locale that Write() sets.
            Check(archive_write_set_options(writer, "zip:hdrcharset=UTF-8")
                      == ARCHIVE_OK,
                  "zip names");
#endif
        }
        else
        {
            Check(archive_write_set_format_pax_restricted(writer) == ARCHIVE_OK,
                  "tar format");
            // The fastest level: the tests make many packages.
            Check(archive_write_add_filter_xz(writer) == ARCHIVE_OK
                      && archive_write_set_options(writer,
                                                   "xz:compression-level=1")
                             == ARCHIVE_OK,
                  "xz filter");
        }
        Check(options.empty()
                  || archive_write_set_options(writer, options.c_str())
                         == ARCHIVE_OK,
              "writer options " + options);
        Write(path, entries, writer);
    }

    std::string
    PackageBytes(const std::vector<Entry> &entries,
                 PackageFormat format,
                 const std::string &options)
    {
        const TempDirectory directory;
        WritePackage(directory / "package", entries, format, options);
        return ReadText(directory / "package");
    }

    std::string
    TarBytes(const std::vector<Entry> &entries)
    {
        const TempDirectory directory;
        archive *writer = archive_write_new();
        Check(archive_write_set_format_pax_restricted(writer) == ARCHIVE_OK,
              "tar format");
        Write(directory / "package", entries, writer);
        return ReadText(directory / "package");
    }

    std::string
    XzBytes(const std::string &data, XzCheck check)
    {
        lzma_options_lzma options{};
        Check(lzma_lzma_preset(&options, 1) == 0, "xz preset");
        const lzma_filter filters[] = { { LZMA_FILTER_LZMA2, &options },
                                        { LZMA_VLI_UNKNOWN, nullptr } };
        lzma_stream stream = LZMA_STREAM_INIT;
        Check(lzma_stream_encoder(&stream,
                                  filters,
                                  check == XzCheck::kNone    ? LZMA_CHECK_NONE
                                  : check == XzCheck::kCrc32 ? LZMA_CHECK_CRC32
                                  : check == XzCheck::kCrc64
                                      ? LZMA_CHECK_CRC64
                                      : LZMA_CHECK_SHA256)
                  == LZMA_OK,
              "xz encoder");
        std::string out(data.size() + data.size() / 2 + 4096, '\0');
        stream.next_in = reinterpret_cast<const std::uint8_t *>(data.data());
        stream.avail_in = data.size();
        stream.next_out = reinterpret_cast<std::uint8_t *>(out.data());
        stream.avail_out = out.size();
        Check(lzma_code(&stream, LZMA_FINISH) == LZMA_STREAM_END, "xz encode");
        out.resize(out.size() - stream.avail_out);
        lzma_end(&stream);
        return out;
    }

    std::string
    TazelPackage(const std::string &directory,
                 const std::string &version,
                 PackageFormat format)
    {
        const std::string program
            = directory + "/bin/" + std::string(TazelExecutableName());
        return PackageBytes(
            { Directory(directory),
              Directory(directory + "/bin"),
              File(program, std::string(kFakeTazel[0].View()), 0755),
              File(directory + "/bin/tazel.version", version),
              File(directory + "/README", "fake\n") },
            format);
    }

} // namespace Canonique::Tazelish::Testing
