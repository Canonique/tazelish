// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

#include "Canonique/Archive/Archive.hpp"
#include "Tests/Support/Archives.hpp"
#include "Tests/Support/Expect.hpp"
#include "Tests/Support/Files.hpp"

namespace Tazelish = Canonique::Tazelish;
namespace fs = Tazelish::fs;
using Canonique::Tazelish::Testing::Directory;
using Canonique::Tazelish::Testing::Entry;
using Canonique::Tazelish::Testing::EntryType;
using Canonique::Tazelish::Testing::File;
using Canonique::Tazelish::Testing::PackageBytes;
using Canonique::Tazelish::Testing::ReadText;
using Canonique::Tazelish::Testing::Symlink;
using Canonique::Tazelish::Testing::TarBytes;
using Canonique::Tazelish::Testing::TempDirectory;
using Canonique::Tazelish::Testing::WritePackage;
using Canonique::Tazelish::Testing::WriteText;
using Canonique::Tazelish::Testing::XzBytes;
using Canonique::Tazelish::Testing::XzCheck;
using Tazelish::Diag;
using Tazelish::PackageFormat;

namespace
{
    const std::string kTop = "tazel-1.0.0-linux-x64";

    /// Extracts the entries into "out" of a fresh directory and returns the
    /// status; nothing may appear beside "out".
    struct Extraction
    {
        TempDirectory directory;

        Tazelish::Status
        Run(const std::vector<Entry> &entries,
            PackageFormat format = PackageFormat::kTarXz,
            const Tazelish::ExtractionLimits &limits = {})
        {
            WritePackage(directory / "package", entries, format);
            return Extract(format, limits);
        }
        Tazelish::Status
        RunBytes(const std::string &package,
                 PackageFormat format = PackageFormat::kTarXz,
                 const Tazelish::ExtractionLimits &limits = {})
        {
            WriteText(directory / "package", package);
            return Extract(format, limits);
        }
        Tazelish::Status
        Extract(PackageFormat format, const Tazelish::ExtractionLimits &limits)
        {
            return Tazelish::ExtractPackage(directory / "package",
                                            directory / "parent" / "out",
                                            kTop,
                                            format,
                                            limits);
        }
        fs::path
        Out() const
        {
            return directory / "parent" / "out";
        }
        /// The entries of the directory that holds the destination.
        std::size_t
        Siblings() const
        {
            std::error_code error;
            std::size_t count = 0;
            for (fs::directory_iterator it(directory / "parent", error), end;
                 !error && it != end;
                 it.increment(error))
            {
                ++count;
            }
            return count;
        }
    };

    void
    Rejected(const std::vector<Entry> &entries,
             Diag code = Diag::kUnsafeArchiveEntry,
             PackageFormat format = PackageFormat::kTarXz)
    {
        Extraction extraction;
        REQUIRE_FAILS(extraction.Run(entries, format), code);
        // A rejected package leaves nothing behind, neither inside nor beside
        // the destination.
        CHECK(extraction.Siblings() == 0);
    }

    /// As Rejected, for a package given by its bytes.
    void
    RejectedBytes(const std::string &package,
                  PackageFormat format,
                  Diag code,
                  const Tazelish::ExtractionLimits &limits = {})
    {
        Extraction extraction;
        REQUIRE_FAILS(extraction.RunBytes(package, format, limits), code);
        CHECK(extraction.Siblings() == 0);
    }

#if !defined(_WIN32)
    fs::perms
    Mode(const fs::path &path)
    {
        return fs::status(path).permissions();
    }
#endif

    /// Writes a little-endian number of `bytes` bytes at `position`.
    void
    Put(std::string &zip,
        std::size_t position,
        std::uint32_t value,
        std::size_t bytes)
    {
        for (std::size_t i = 0; i < bytes; ++i)
        {
            zip.at(position + i)
                = static_cast<char>((value >> (8U * i)) & 0xffU);
        }
    }

    /// Changes a field in the headers of the ZIP entry `name`: at `local` in
    /// its local header and at `central` in the central directory.
    std::string
    PatchZip(std::string zip,
             const std::string &name,
             std::size_t local,
             std::size_t central,
             std::uint32_t value,
             std::size_t bytes)
    {
        struct Header
        {
            std::string signature;
            std::size_t nameAt;
            std::size_t field;
        };
        int patched = 0;
        for (const Header &header : { Header{ "PK\x03\x04", 30, local },
                                      Header{ "PK\x01\x02", 46, central } })
        {
            for (auto at = zip.find(header.signature); at != std::string::npos;
                 at = zip.find(header.signature, at + 1))
            {
                if (zip.compare(at + header.nameAt, name.size(), name) == 0)
                {
                    // 0: this header has no such field.
                    if (header.field != 0)
                    {
                        Put(zip, at + header.field, value, bytes);
                    }
                    ++patched;
                }
            }
        }
        REQUIRE(patched == 2);
        return zip;
    }

    /// Two small files and a directory, for the tests of compressions.
    std::vector<Entry>
    Plain()
    {
        return { Directory(kTop),
                 File(kTop + "/text", std::string(3000, 't')),
                 File(kTop + "/sub/more", "more") };
    }

    void
    ExtractsPlain(const std::string &package, PackageFormat format)
    {
        Extraction extraction;
        REQUIRE_OK(extraction.RunBytes(package, format));
        CHECK(ReadText(extraction.Out() / "text") == std::string(3000, 't'));
        CHECK(ReadText(extraction.Out() / "sub/more") == "more");
    }
} // namespace

TEST_CASE("entry names must stay inside the one top-level directory",
          "[archive]")
{
    for (const std::string name : { "",
                                    "/etc/passwd",
                                    "/",
                                    "..",
                                    "tazel/../x",
                                    "tazel/..",
                                    "tazel/./x",
                                    "tazel//x",
                                    "./tazel/x",
                                    "tazel\\x",
                                    "C:/x",
                                    "tazel/a:b",
                                    "tazel/a\nb",
                                    "tazel/a\x7f" })
    {
        INFO(name);
        CHECK_FALSE(static_cast<bool>(Tazelish::CheckEntryName(name, "tazel")));
    }
    REQUIRE_FAILS(Tazelish::CheckEntryName("other/x", "tazel"),
                  Diag::kInvalidPackageLayout);
    REQUIRE_FAILS(Tazelish::CheckEntryName("tazel-evil/x", "tazel"),
                  Diag::kInvalidPackageLayout);
    auto relative = Tazelish::CheckEntryName("tazel/bin/tazel", "tazel");
    REQUIRE_OK(relative);
    CHECK(*relative == "bin/tazel");
    auto top = Tazelish::CheckEntryName("tazel/", "tazel");
    REQUIRE_OK(top);
    CHECK(top->empty());
}

TEST_CASE("symbolic link targets must stay inside the package", "[archive]")
{
    REQUIRE_OK(Tazelish::CheckSymlinkTarget("bin/alias", "tazel"));
    REQUIRE_OK(Tazelish::CheckSymlinkTarget("bin/alias", "../lib/tazel"));
    REQUIRE_OK(Tazelish::CheckSymlinkTarget("a/b/c", "../../d"));
    for (const auto &[entry, target] :
         std::vector<std::pair<std::string, std::string>>{
             { "alias", "" },
             { "alias", "/bin/sh" },
             { "alias", "../x" },
             { "bin/alias", "../../x" },
             { "bin/alias", "x/../../../y" },
             { "alias", "a\\..\\x" },
             { "alias", "C:x" },
             { "alias", "a\nb" },
         })
    {
        INFO(entry + " -> " + target);
        REQUIRE_FAILS(Tazelish::CheckSymlinkTarget(entry, target),
                      Diag::kUnsafeArchiveEntry);
    }
}

TEST_CASE("a package is extracted with safe permissions", "[archive]")
{
    for (const auto format : { PackageFormat::kTarXz, PackageFormat::kZip })
    {
        Extraction extraction;
        REQUIRE_OK(extraction.Run({ Directory(kTop, 0777),
                                    Directory(kTop + "/bin", 0700),
                                    File(kTop + "/bin/tazel", "program", 06755),
                                    File(kTop + "/data", "text", 0666),
                                    File(kTop + "/empty", ""),
                                    File(kTop + "/deep/er/file", "x") },
                                  format));
        const fs::path out = extraction.Out();
        CHECK(ReadText(out / "bin/tazel") == "program");
        CHECK(ReadText(out / "data") == "text");
        CHECK(ReadText(out / "empty").empty());
        CHECK(ReadText(out / "deep/er/file") == "x");
#if !defined(_WIN32)
        CHECK(Mode(out / "bin/tazel") == fs::perms(0755));
        CHECK(Mode(out / "data") == fs::perms(0644));
        CHECK(Mode(out / "bin") == fs::perms(0755));
#endif
    }
}

TEST_CASE("a TAR.XZ package may hold links that stay inside it", "[archive]")
{
#if defined(_WIN32)
    SKIP("packages have no symbolic links on Windows");
#endif
    Extraction extraction;
    REQUIRE_OK(extraction.Run({ Directory(kTop),
                                File(kTop + "/bin/tazel", "program", 0755),
                                Symlink(kTop + "/bin/alias", "tazel"),
                                Symlink(kTop + "/lib", "bin") }));
    CHECK(ReadText(extraction.Out() / "bin/alias") == "program");
    CHECK(ReadText(extraction.Out() / "lib/tazel") == "program");
}

TEST_CASE("a ZIP package holds no links at all", "[archive]")
{
    Rejected({ Directory(kTop),
               File(kTop + "/tazel", "program"),
               Symlink(kTop + "/alias", "tazel") },
             Diag::kUnsafeArchiveEntry,
             PackageFormat::kZip);
}

TEST_CASE("every integrity check of XZ is read", "[archive]")
{
    const std::string tar = TarBytes(Plain());
    for (const auto check :
         { XzCheck::kNone, XzCheck::kCrc32, XzCheck::kCrc64, XzCheck::kSha256 })
    {
        INFO(static_cast<int>(check));
        ExtractsPlain(XzBytes(tar, check), PackageFormat::kTarXz);
    }
}

TEST_CASE("stored and deflated ZIP entries are read", "[archive]")
{
    const std::string stored
        = PackageBytes(Plain(), PackageFormat::kZip, "zip:compression=store");
    const std::string deflated
        = PackageBytes(Plain(), PackageFormat::kZip, "zip:compression=deflate");
    // The two are what they say.
    CHECK(stored.size() > 3000);
    CHECK(deflated.size() < 1500);
    ExtractsPlain(stored, PackageFormat::kZip);
    ExtractsPlain(deflated, PackageFormat::kZip);
}

TEST_CASE("another compression of a package is refused", "[archive]")
{
    const std::string tar = TarBytes(Plain());
    const std::string xz = XzBytes(tar);
    const std::string zip = PackageBytes(Plain(), PackageFormat::kZip);
    // A plain TAR file, one compressed twice, and each format as the other.
    for (const auto &package : { tar, XzBytes(xz), zip })
    {
        RejectedBytes(package, PackageFormat::kTarXz, Diag::kArchiveFailure);
    }
    for (const auto &package : { tar, xz })
    {
        RejectedBytes(package, PackageFormat::kZip, Diag::kArchiveFailure);
    }
    // gzip, bzip2 and Zstandard are not decompressed: the first bytes suffice.
    for (const auto &magic : { std::string("\x1f\x8b\x08\x00", 4),
                               std::string("BZh9"),
                               std::string("\x28\xb5\x2f\xfd", 4) })
    {
        RejectedBytes(magic + tar,
                      PackageFormat::kTarXz,
                      Diag::kArchiveFailure);
    }
}

TEST_CASE("XZ filters beside LZMA2 are refused", "[archive]")
{
    // A directory and a file, compressed with `xz --lzma2`, `--x86 --lzma2`
    // and `--delta --lzma2`. The decoders of the last two are not built.
    const std::string plain(
        "\xfd\x37\x7a\x58\x5a\x00\x00\x04\xe6\xd6\xb4\x46\x03\xc0\x68\x80"
        "\x14\x21\x01\x0c\x00\x00\x00\x00\x79\x4f\x10\x96\xe0\x09\xff\x00"
        "\x60\x5d\x00\x3a\x18\x4b\xba\xe8\x75\xc6\x3e\x6a\xf6\xdc\x68\xc6"
        "\x51\x2b\x88\x0b\x56\x25\x49\xb1\x4a\xe1\x59\x67\x2b\xa7\x29\x55"
        "\xb2\x1b\xd0\x3f\x1d\x23\x34\xea\x58\xe0\x8d\x53\x8e\xc6\x3f\x61"
        "\x59\x36\xd9\xb0\x67\x3e\x64\xe3\x06\xa3\x8e\x4a\x48\x51\x87\x52"
        "\x73\xda\xf3\x62\xda\x40\xae\x76\xd2\x10\xf4\xce\x4b\xc8\x3f\x44"
        "\x88\x68\x34\x88\xf2\xc4\x52\x18\x27\x20\xdc\x1a\x90\x44\x69\x5b"
        "\x2e\x66\x00\x00\xe0\x6b\x5e\x9f\x4e\xf3\x84\x2b\x00\x01\x80\x01"
        "\x80\x14\x00\x00\x22\x54\xf3\x16\xb1\xc4\x67\xfb\x02\x00\x00\x00"
        "\x00\x04\x59\x5a",
        164);
    const std::string x86(
        "\xfd\x37\x7a\x58\x5a\x00\x00\x04\xe6\xd6\xb4\x46\x04\xc1\x68\x80"
        "\x14\x04\x00\x21\x01\x0c\x00\x00\x00\x00\x00\x00\xff\xba\xa4\x3b"
        "\xe0\x09\xff\x00\x60\x5d\x00\x3a\x18\x4b\xba\xe8\x75\xc6\x3e\x6a"
        "\xf6\xdc\x68\xc6\x51\x2b\x88\x0b\x56\x25\x49\xb1\x4a\xe1\x59\x67"
        "\x2b\xa7\x29\x55\xb2\x1b\xd0\x3f\x1d\x23\x34\xea\x58\xe0\x8d\x53"
        "\x8e\xc6\x3f\x61\x59\x36\xd9\xb0\x67\x3e\x64\xe3\x06\xa3\x8e\x4a"
        "\x48\x51\x87\x52\x73\xda\xf3\x62\xda\x40\xae\x76\xd2\x10\xf4\xce"
        "\x4b\xc8\x3f\x44\x88\x68\x34\x88\xf2\xc4\x52\x18\x27\x20\xdc\x1a"
        "\x90\x44\x69\x5b\x2e\x66\x00\x00\xe0\x6b\x5e\x9f\x4e\xf3\x84\x2b"
        "\x00\x01\x84\x01\x80\x14\x00\x00\x34\x16\x62\x8d\xb1\xc4\x67\xfb"
        "\x02\x00\x00\x00\x00\x04\x59\x5a",
        168);
    const std::string delta(
        "\xfd\x37\x7a\x58\x5a\x00\x00\x04\xe6\xd6\xb4\x46\x04\xc1\x79\x80"
        "\x14\x03\x01\x00\x21\x01\x0c\x00\x00\x00\x00\x00\x55\x4c\x09\x7c"
        "\xe0\x09\xff\x00\x71\x5d\x00\x3a\x3b\x3f\x2e\xba\xbe\xb1\x97\x31"
        "\x36\x0c\x25\x38\xc8\x65\x1f\x1c\x42\x99\x18\x36\x50\x75\xd9\x75"
        "\x6f\x97\x29\x2a\x4b\xdd\x6d\xef\x99\x7c\x9b\xcf\xcf\x88\x3f\xef"
        "\x5a\xe9\x0b\x34\xdb\x55\x31\x34\xee\x26\xad\xab\xb6\xe8\x62\xf5"
        "\x27\xd5\xb7\x88\x74\x7b\x4b\x4e\xf8\x9e\x7a\x92\x1a\xf1\xd6\x69"
        "\x7b\x3d\x14\x50\x62\x12\xde\xfe\xff\x59\x11\xf9\x38\x8c\x37\x13"
        "\x11\xf3\x50\x6f\xff\x40\xd9\x0e\x73\xcd\x0b\x2c\xe8\x3c\xea\xda"
        "\x6f\xdd\xdc\xaa\x49\xac\xa4\x00\x00\x00\x00\x00\xe0\x6b\x5e\x9f"
        "\x4e\xf3\x84\x2b\x00\x01\x95\x01\x80\x14\x00\x00\x0a\xc7\xe8\x45"
        "\xb1\xc4\x67\xfb\x02\x00\x00\x00\x00\x04\x59\x5a",
        188);
    Extraction extraction;
    REQUIRE_OK(extraction.RunBytes(plain));
    CHECK(ReadText(extraction.Out() / "a") == "x");
    RejectedBytes(x86, PackageFormat::kTarXz, Diag::kArchiveFailure);
    RejectedBytes(delta, PackageFormat::kTarXz, Diag::kArchiveFailure);
}

TEST_CASE("other ZIP compressions and encryption are refused", "[archive]")
{
    // Methods the writer can make.
    for (const std::string method : { "lzma", "xz" })
    {
        INFO(method);
        RejectedBytes(PackageBytes(Plain(),
                                   PackageFormat::kZip,
                                   "zip:compression=" + method),
                      PackageFormat::kZip,
                      Diag::kUnsafeArchiveEntry);
    }
    // Deflate64, bzip2, Zstandard and PPMd, by the number in the headers.
    const std::string zip = PackageBytes(Plain(), PackageFormat::kZip);
    for (const std::uint32_t method : { 9U, 12U, 93U, 98U })
    {
        INFO(method);
        RejectedBytes(PatchZip(zip, kTop + "/text", 8, 10, method, 2),
                      PackageFormat::kZip,
                      Diag::kUnsafeArchiveEntry);
    }
    // The first bit of the flags: the entry is encrypted.
    const std::string stored
        = PackageBytes(Plain(), PackageFormat::kZip, "zip:compression=store");
    RejectedBytes(PatchZip(stored, kTop + "/text", 6, 8, 0x0009U, 2),
                  PackageFormat::kZip,
                  Diag::kUnsafeArchiveEntry);
}

TEST_CASE("a ZIP entry that is no file or directory is refused", "[archive]")
{
    const std::string zip = PackageBytes(Plain(), PackageFormat::kZip);
    // A character device, a block device and a socket, in the Unix mode that
    // the central directory holds.
    for (const std::uint32_t type : { 0020000U, 0060000U, 0140000U })
    {
        INFO(type);
        RejectedBytes(
            PatchZip(zip, kTop + "/text", 0, 38, (type | 0644U) << 16U, 4),
            PackageFormat::kZip,
            Diag::kUnsafeArchiveEntry);
    }
    // libarchive reads a FIFO as a file (Info-Zip writes one for data from a
    // pipe): what comes out is a plain file.
    Extraction extraction;
    REQUIRE_OK(extraction.RunBytes(
        PatchZip(zip, kTop + "/text", 0, 38, (0010000U | 0644U) << 16U, 4),
        PackageFormat::kZip));
    CHECK(fs::is_regular_file(fs::symlink_status(extraction.Out() / "text")));
}

TEST_CASE("names that Windows would read otherwise are refused", "[archive]")
{
    for (const std::string name : { "CON",
                                    "nul.txt",
                                    "bin/Aux",
                                    "prn .log",
                                    "COM1",
                                    "lpt9.tar.xz",
                                    "com\xc2\xb2",
                                    "conin$",
                                    "dir./file",
                                    "file.",
                                    "file ",
                                    "a<b",
                                    "a>b",
                                    "a\"b",
                                    "a|b",
                                    "a?b",
                                    "a*b" })
    {
        INFO(name);
        CHECK_FALSE(static_cast<bool>(Tazelish::CheckWindowsName(name)));
        Rejected({ Directory(kTop), File(kTop + "/" + name, "x") },
                 Diag::kUnsafeArchiveEntry,
                 PackageFormat::kZip);
    }
    for (const std::string name : { "console",
                                    "nul1",
                                    "COM10",
                                    "lpt",
                                    ".hidden",
                                    "a b/c.d",
                                    "bin/tazel.exe" })
    {
        INFO(name);
        CHECK(static_cast<bool>(Tazelish::CheckWindowsName(name)));
    }
}

TEST_CASE("names beyond ASCII are extracted", "[archive]")
{
    // Latin, Turkish and Japanese letters, as UTF-8.
    const std::string name
        = "\xc3\xa9t\xc3\xa9-\xc4\x9f\xc4\xb1-\xe6\x97\xa5.txt";
    for (const auto format : { PackageFormat::kTarXz, PackageFormat::kZip })
    {
        Extraction extraction;
        REQUIRE_OK(
            extraction.Run({ Directory(kTop), File(kTop + "/" + name, "x") },
                           format));
        CHECK(ReadText(extraction.Out() / Tazelish::PathFromText(name)) == "x");
    }
}

TEST_CASE("paths that leave the destination are refused", "[archive]")
{
    const std::vector<Entry> base
        = { Directory(kTop), File(kTop + "/ok", "ok") };
    for (const std::string &name : { kTop + "/../escaped",
                                     std::string("/tmp/tazelish-test-escaped"),
                                     std::string("../escaped"),
                                     kTop + "/a/../../escaped",
                                     kTop + "/a\\..\\..\\..\\escaped",
                                     std::string("C:/escaped") })
    {
        INFO(name);
        auto entries = base;
        entries.push_back(File(name, "evil"));
        for (const auto format : { PackageFormat::kTarXz, PackageFormat::kZip })
        {
            Extraction extraction;
            const auto status = extraction.Run(entries, format);
            CHECK_FALSE(static_cast<bool>(status));
            CHECK(extraction.Siblings() == 0);
        }
    }
    CHECK_FALSE(fs::exists("/tmp/tazelish-test-escaped"));
}

TEST_CASE("links and special files are refused", "[archive]")
{
    const Entry top = Directory(kTop);
    Rejected({ top,
               File(kTop + "/a", "a"),
               Entry{ kTop + "/b", EntryType::kHardLink, kTop + "/a" } });
    Rejected(
        { top, Entry{ kTop + "/b", EntryType::kHardLink, "/etc/passwd" } });
    Rejected({ top, Entry{ kTop + "/pipe", EntryType::kFifo, "" } });
    Rejected(
        { top, Entry{ kTop + "/device", EntryType::kCharacterDevice, "" } });
    Rejected({ top, Symlink(kTop + "/out", "/etc") });
    Rejected({ top, Symlink(kTop + "/out", "..") });
    Rejected({ top, Symlink(kTop + "/out", "../sibling") });
    Rejected({ top, Symlink(kTop + "/out", "/etc") },
             Diag::kUnsafeArchiveEntry,
             PackageFormat::kZip);
    // A link with nothing at its end.
    Rejected({ top, Symlink(kTop + "/dangling", "nothing") });
}

TEST_CASE("a chain of links cannot climb out", "[archive]")
{
    // "up" stays inside by itself and "out" looks harmless lexically, but
    // together they reach the parent.
    Rejected({ Directory(kTop),
               Directory(kTop + "/a"),
               Symlink(kTop + "/a/up", ".."),
               Symlink(kTop + "/out", "a/up/..") });
}

TEST_CASE("nothing is written through a link", "[archive]")
{
    Extraction extraction;
    const auto status = extraction.Run({ Directory(kTop),
                                         Directory(kTop + "/real"),
                                         Symlink(kTop + "/alias", "real"),
                                         File(kTop + "/alias/file", "x") });
    CHECK_FALSE(static_cast<bool>(status));
    CHECK(extraction.Siblings() == 0);
}

TEST_CASE("an entry cannot replace an earlier one", "[archive]")
{
    Extraction extraction;
    const auto status = extraction.Run({ Directory(kTop),
                                         File(kTop + "/a", "first"),
                                         File(kTop + "/a", "second") });
    if (status)
    {
        CHECK(ReadText(extraction.Out() / "a") == "first");
    }
    else
    {
        CHECK(extraction.Siblings() == 0);
    }
}

TEST_CASE("the package layout is one directory with the expected name",
          "[archive]")
{
    Rejected({}, Diag::kInvalidPackageLayout);
    Rejected({ Directory("other"), File("other/x", "x") },
             Diag::kInvalidPackageLayout);
    Rejected({ File(kTop, "a file, not a directory") },
             Diag::kInvalidPackageLayout);
    Rejected({ Directory(kTop), File("loose", "x") },
             Diag::kInvalidPackageLayout);
}

TEST_CASE("the size and entry limits stop large packages", "[archive]")
{
    const std::vector<Entry> entries
        = { Directory(kTop),
            File(kTop + "/a", std::string(600, 'a')),
            File(kTop + "/b", std::string(600, 'b')) };
    for (const auto format : { PackageFormat::kTarXz, PackageFormat::kZip })
    {
        Extraction fits;
        REQUIRE_OK(
            fits.Run(entries, format, Tazelish::ExtractionLimits{ 3, 1200 }));
        Extraction bytes;
        REQUIRE_FAILS(
            bytes.Run(entries, format, Tazelish::ExtractionLimits{ 3, 1199 }),
            Diag::kUnsafeArchiveEntry);
        CHECK(bytes.Siblings() == 0);
        Extraction count;
        REQUIRE_FAILS(
            count.Run(entries, format, Tazelish::ExtractionLimits{ 2, 1200 }),
            Diag::kUnsafeArchiveEntry);
        CHECK(count.Siblings() == 0);
    }
}

TEST_CASE("damaged packages and an existing destination fail", "[archive]")
{
    const TempDirectory directory;
    const std::string good = PackageBytes(
        { Directory(kTop), File(kTop + "/a", std::string(100000, 'a')) });

    WriteText(directory / "truncated", good.substr(0, good.size() / 2));
    CHECK_FALSE(
        static_cast<bool>(Tazelish::ExtractPackage(directory / "truncated",
                                                   directory / "one",
                                                   kTop)));
    CHECK_FALSE(fs::exists(directory / "one"));

    WriteText(directory / "garbage", "this is not an archive");
    CHECK_FALSE(
        static_cast<bool>(Tazelish::ExtractPackage(directory / "garbage",
                                                   directory / "two",
                                                   kTop)));
    CHECK_FALSE(fs::exists(directory / "two"));

    WriteText(directory / "good", good);
    WriteText(directory / "three/keep", "mine");
    REQUIRE_FAILS(
        Tazelish::ExtractPackage(directory / "good", directory / "three", kTop),
        Diag::kArchiveFailure);
    CHECK(ReadText(directory / "three/keep") == "mine");
}

TEST_CASE("a truncated or corrupted package is refused", "[archive]")
{
    std::string content;
    for (int i = 0; i < 40000; ++i)
    {
        content += static_cast<char>('a' + (i * 7 + i / 251) % 26);
    }
    const std::vector<Entry> entries
        = { Directory(kTop), File(kTop + "/a", content) };
    const std::string xz = PackageBytes(entries);
    const std::string deflated = PackageBytes(entries, PackageFormat::kZip);
    const std::string stored
        = PackageBytes(entries, PackageFormat::kZip, "zip:compression=store");

    for (const auto &[package, format] :
         std::vector<std::pair<std::string, PackageFormat>>{
             { xz, PackageFormat::kTarXz },
             { deflated, PackageFormat::kZip },
             { stored, PackageFormat::kZip } })
    {
        for (const std::size_t length :
             { std::size_t{ 0 }, std::size_t{ 10 }, package.size() / 2 })
        {
            INFO(length);
            Extraction extraction;
            CHECK_FALSE(static_cast<bool>(
                extraction.RunBytes(package.substr(0, length), format)));
            CHECK(extraction.Siblings() == 0);
        }
        // One changed byte in the middle of the data: the integrity check of
        // XZ or the CRC32 of the ZIP entry finds it.
        std::string changed = package;
        changed[changed.size() / 2]
            = static_cast<char>(changed[changed.size() / 2] ^ 0x40);
        Extraction extraction;
        CHECK_FALSE(static_cast<bool>(extraction.RunBytes(changed, format)));
        CHECK(extraction.Siblings() == 0);
    }
    // A ZIP file without the end of its central directory.
    Extraction extraction;
    CHECK_FALSE(static_cast<bool>(
        extraction.RunBytes(deflated.substr(0, deflated.size() - 1),
                            PackageFormat::kZip)));
    CHECK(extraction.Siblings() == 0);
}

TEST_CASE("a package that expands far beyond its size is stopped", "[archive]")
{
    const std::vector<Entry> entries
        = { Directory(kTop),
            File(kTop + "/zeros", std::string(8U << 20U, '\0')) };
    const Tazelish::ExtractionLimits limits{ 10, 1U << 20U };
    const std::string xz = PackageBytes(entries);
    const std::string zip = PackageBytes(entries, PackageFormat::kZip);
    CHECK(xz.size() < 20000);
    CHECK(zip.size() < 20000);
    RejectedBytes(xz, PackageFormat::kTarXz, Diag::kUnsafeArchiveEntry, limits);
    RejectedBytes(zip, PackageFormat::kZip, Diag::kUnsafeArchiveEntry, limits);
    // A ZIP entry that declares one byte and holds more is an error too.
    RejectedBytes(PatchZip(zip, kTop + "/zeros", 0, 24, 1U, 4),
                  PackageFormat::kZip,
                  Diag::kArchiveFailure,
                  limits);
}

TEST_CASE("many entries are stopped", "[archive]")
{
    std::vector<Entry> entries = { Directory(kTop) };
    for (int i = 0; i < 300; ++i)
    {
        entries.push_back(File(kTop + "/" + std::to_string(i), ""));
    }
    for (const auto format : { PackageFormat::kTarXz, PackageFormat::kZip })
    {
        RejectedBytes(PackageBytes(entries, format),
                      format,
                      Diag::kUnsafeArchiveEntry,
                      Tazelish::ExtractionLimits{ 200, 1U << 20U });
    }
}
