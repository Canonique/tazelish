// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <iterator>

#include "Tests/Support/Check.hpp"
#include "Tests/Support/Files.hpp"

namespace Canonique::Tazelish::Testing
{
    void
    Die(const std::string &message)
    {
        std::fprintf(stderr, "test fixture failure: %s\n", message.c_str());
        std::abort();
    }

    void
    Check(bool condition, const std::string &message)
    {
        if (!condition)
        {
            Die(message);
        }
    }

    TempDirectory::TempDirectory()
    {
        const char *base = std::getenv("TEST_TMPDIR");
        std::string pattern
            = std::string(base != nullptr ? base : "/tmp") + "/tazelish-XXXXXX";
        Check(mkdtemp(pattern.data()) != nullptr, "mkdtemp " + pattern);
        path_ = fs::canonical(pattern);
    }

    TempDirectory::~TempDirectory()
    {
        std::error_code ignored;
        fs::remove_all(path_, ignored);
    }

    void
    WriteText(const fs::path &path, std::string_view content)
    {
        std::error_code error;
        fs::create_directories(path.parent_path(), error);
        std::ofstream file(path, std::ios::binary | std::ios::trunc);
        file.write(content.data(),
                   static_cast<std::streamsize>(content.size()));
        file.close();
        Check(!file.fail(), "could not write " + path.string());
    }

    std::string
    ReadText(const fs::path &path)
    {
        std::ifstream file(path, std::ios::binary);
        Check(static_cast<bool>(file), "could not read " + path.string());
        return std::string((std::istreambuf_iterator<char>(file)),
                           std::istreambuf_iterator<char>());
    }

} // namespace Canonique::Tazelish::Testing
