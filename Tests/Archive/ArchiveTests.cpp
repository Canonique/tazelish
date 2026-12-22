// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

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
using Canonique::Tazelish::Testing::TempDirectory;
using Canonique::Tazelish::Testing::WritePackage;
using Canonique::Tazelish::Testing::WriteText;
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

    fs::perms
    Mode(const fs::path &path)
    {
        return fs::status(path).permissions();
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
                                    File(kTop + "/deep/er/file", "x"),
                                    Symlink(kTop + "/bin/alias", "tazel") },
                                  format));
        const fs::path out = extraction.Out();
        CHECK(ReadText(out / "bin/tazel") == "program");
        CHECK(ReadText(out / "data") == "text");
        CHECK(ReadText(out / "empty").empty());
        CHECK(ReadText(out / "deep/er/file") == "x");
        CHECK(ReadText(out / "bin/alias") == "program");
        CHECK(Mode(out / "bin/tazel") == fs::perms(0755));
        CHECK(Mode(out / "data") == fs::perms(0644));
        CHECK(Mode(out / "bin") == fs::perms(0755));
    }
}

TEST_CASE("paths that leave the destination are refused", "[archive]")
{
    const std::vector<Entry> base
        = { Directory(kTop), File(kTop + "/ok", "ok") };
    for (const std::string &name : { kTop + "/../escaped",
                                     std::string("/tmp/tazelish-test-escaped"),
                                     std::string("../escaped"),
                                     kTop + "/a/../../escaped" })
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
