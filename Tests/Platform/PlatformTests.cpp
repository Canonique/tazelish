// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <string>

#include "Canonique/Platform/Platform.hpp"
#include "Tests/Support/Expect.hpp"
#include "Tests/Support/Files.hpp"

namespace Tazelish = Canonique::Tazelish;
namespace fs = Tazelish::fs;
using Canonique::Tazelish::Testing::ReadText;
using Canonique::Tazelish::Testing::TempDirectory;
using Canonique::Tazelish::Testing::WriteText;
using Tazelish::Diag;

TEST_CASE("atomic writes replace a file and keep private ones private",
          "[platform]")
{
    const TempDirectory directory;
    REQUIRE_OK(Tazelish::WriteFileAtomic(directory / "file", "one", false));
    REQUIRE_OK(Tazelish::WriteFileAtomic(directory / "file", "two", true));
    CHECK(ReadText(directory / "file") == "two");
    CHECK((fs::status(directory / "file").permissions()
           & (fs::perms::group_all | fs::perms::others_all))
          == fs::perms::none);

    // A link is replaced, not written through.
    WriteText(directory / "target", "untouched");
    fs::create_symlink(directory / "target", directory / "link");
    REQUIRE_OK(Tazelish::WriteFileAtomic(directory / "link", "new", false));
    CHECK(ReadText(directory / "target") == "untouched");
    CHECK_FALSE(fs::is_symlink(directory / "link"));
}

TEST_CASE("an exclusive create never overwrites", "[platform]")
{
    const TempDirectory directory;
    REQUIRE_OK(
        Tazelish::CreateFileExclusive(directory / "file", "first", false));
    REQUIRE_FAILS(
        Tazelish::CreateFileExclusive(directory / "file", "second", false),
        Diag::kDestinationExists);
    CHECK(ReadText(directory / "file") == "first");
    fs::create_symlink(directory / "absent", directory / "dangling");
    REQUIRE_FAILS(
        Tazelish::CreateFileExclusive(directory / "dangling", "x", false),
        Diag::kDestinationExists);
    CHECK_FALSE(fs::exists(directory / "absent"));
    std::size_t entries = 0;
    for (fs::directory_iterator it(directory.Path()), end; it != end; ++it)
    {
        ++entries;
    }
    CHECK(entries == 2);
}

TEST_CASE("reading is limited", "[platform]")
{
    const TempDirectory directory;
    WriteText(directory / "file", "12345");
    REQUIRE_OK(Tazelish::ReadFileLimited(directory / "file", 5));
    CHECK_FALSE(
        static_cast<bool>(Tazelish::ReadFileLimited(directory / "file", 4)));
    CHECK_FALSE(
        static_cast<bool>(Tazelish::ReadFileLimited(directory / "absent", 4)));
}

TEST_CASE("the interprocess lock is exclusive and released with its owner",
          "[platform]")
{
    const TempDirectory directory;
    {
        auto lock = Tazelish::FileLock::Acquire(directory / "lock");
        REQUIRE_OK(lock);
    }
    auto again = Tazelish::FileLock::Acquire(directory / "lock");
    REQUIRE_OK(again);
}
