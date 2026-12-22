// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <string>
#include <string_view>

#include "Canonique/Platform/Platform.hpp"

namespace Canonique::Tazelish::Testing
{
    /// A directory of its own for one test, removed with everything in it at
    /// the end.
    class TempDirectory
    {
    public:
        TempDirectory();
        ~TempDirectory();
        TempDirectory(const TempDirectory &) = delete;
        TempDirectory &
        operator=(const TempDirectory &) = delete;

        const fs::path &
        Path() const
        {
            return path_;
        }
        fs::path
        operator/(const fs::path &name) const
        {
            return path_ / name;
        }

    private:
        fs::path path_;
    };

    /// Writes a file, creating its parent directories.
    void
    WriteText(const fs::path &path, std::string_view content);
    std::string
    ReadText(const fs::path &path);

} // namespace Canonique::Tazelish::Testing
