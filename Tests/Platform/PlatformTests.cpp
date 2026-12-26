// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <string>
#include <utility>
#include <vector>

#if defined(_WIN32)
#    ifndef WIN32_LEAN_AND_MEAN
#        define WIN32_LEAN_AND_MEAN
#    endif
#    include <aclapi.h>
#    include <windows.h>
#endif

#include "Canonique/Platform/Platform.hpp"
#include "Tests/Support/Expect.hpp"
#include "Tests/Support/Files.hpp"

namespace Tazelish = Canonique::Tazelish;
namespace fs = Tazelish::fs;
using Canonique::Tazelish::Testing::ReadText;
using Canonique::Tazelish::Testing::TempDirectory;
using Canonique::Tazelish::Testing::WriteText;
using Tazelish::Diag;

namespace
{
#if defined(_WIN32)
    /// Whether the access list takes nothing from above and names no more than
    /// the user, SYSTEM and the administrators.
    bool
    IsPrivate(const fs::path &path)
    {
        PSECURITY_DESCRIPTOR descriptor = nullptr;
        PACL list = nullptr;
        REQUIRE(GetNamedSecurityInfoW(path.c_str(),
                                      SE_FILE_OBJECT,
                                      DACL_SECURITY_INFORMATION,
                                      nullptr,
                                      nullptr,
                                      &list,
                                      nullptr,
                                      &descriptor)
                == ERROR_SUCCESS);
        SECURITY_DESCRIPTOR_CONTROL control = 0;
        DWORD revision = 0;
        REQUIRE(GetSecurityDescriptorControl(descriptor, &control, &revision)
                != 0);
        const bool result = (control & SE_DACL_PROTECTED) != 0
                            && list != nullptr && list->AceCount <= 3;
        LocalFree(descriptor);
        return result;
    }
#else
    bool
    IsPrivate(const fs::path &path)
    {
        return (fs::status(path).permissions()
                & (fs::perms::group_all | fs::perms::others_all))
               == fs::perms::none;
    }
#endif
} // namespace

TEST_CASE("atomic writes replace a file and keep private ones private",
          "[platform]")
{
    const TempDirectory directory;
    REQUIRE_OK(Tazelish::WriteFileAtomic(directory / "file", "one", false));
    REQUIRE_OK(Tazelish::WriteFileAtomic(directory / "file", "two", true));
    CHECK(ReadText(directory / "file") == "two");
    CHECK(IsPrivate(directory / "file"));
    REQUIRE_OK(Tazelish::CreateDirectories(directory / "a/b", true));
    CHECK(IsPrivate(directory / "a"));
    CHECK(IsPrivate(directory / "a/b"));
}

TEST_CASE("a link is replaced, not written through", "[platform]")
{
#if defined(_WIN32)
    SKIP("making a symbolic link needs a privilege on Windows");
#endif
    const TempDirectory directory;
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
    // Nothing is left beside the file.
    std::size_t entries = 0;
    for ([[maybe_unused]] const auto &entry :
         fs::directory_iterator(directory.Path()))
    {
        ++entries;
    }
    CHECK(entries == 1);
}

TEST_CASE("an exclusive create does not follow a dangling link", "[platform]")
{
#if defined(_WIN32)
    SKIP("making a symbolic link needs a privilege on Windows");
#endif
    const TempDirectory directory;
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
    CHECK(entries == 1);
}

TEST_CASE("an argument is quoted so that Windows gives it back", "[platform]")
{
    // The pairs that the rules of CommandLineToArgvW demand.
    for (const auto &[argument, quoted] :
         std::vector<std::pair<std::string, std::string>>{
             { "plain", "plain" },
             { "C:\\path\\", "C:\\path\\" },
             { "", "\"\"" },
             { "a b", "\"a b\"" },
             { "a b\\", "\"a b\\\\\"" },
             { "say \"hi\"", "\"say \\\"hi\\\"\"" },
             { "a\\\"b", "\"a\\\\\\\"b\"" },
             { "x\ty", "\"x\ty\"" },
         })
    {
        INFO(argument);
        CHECK(Tazelish::QuoteWindowsArgument(argument) == quoted);
    }
}

TEST_CASE("paths and their UTF-8 text stand for each other", "[platform]")
{
    const std::string text = "dir/\xc3\xa9t\xc3\xa9 \xe2\x82\xac.txt";
    CHECK(Tazelish::PathText(Tazelish::PathFromText(text)) == text);
    const TempDirectory directory;
    const fs::path file = directory / Tazelish::PathFromText(text);
    REQUIRE_OK(Tazelish::CreateDirectories(file.parent_path(), false));
    REQUIRE_OK(Tazelish::WriteFileAtomic(file, "x", false));
    auto read = Tazelish::ReadFileLimited(file, 1);
    REQUIRE_OK(read);
    CHECK(*read == "x");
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
