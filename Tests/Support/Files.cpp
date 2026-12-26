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
        const auto given = GetEnvironment("TEST_TMPDIR");
        const fs::path base
            = given ? PathFromText(*given) : fs::temp_directory_path();
        const fs::path directory
            = base / PathFromText("tazelish-" + UniqueSuffix());
        std::error_code error;
        Check(fs::create_directory(directory, error),
              "could not create " + PathText(directory));
        path_ = fs::canonical(directory);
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
        Check(!file.fail(), "could not write " + PathText(path));
    }

    std::string
    ReadText(const fs::path &path)
    {
        std::ifstream file(path, std::ios::binary);
        Check(static_cast<bool>(file), "could not read " + PathText(path));
        return std::string((std::istreambuf_iterator<char>(file)),
                           std::istreambuf_iterator<char>());
    }

} // namespace Canonique::Tazelish::Testing
