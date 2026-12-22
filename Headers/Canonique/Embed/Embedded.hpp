// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstddef>
#include <string_view>

namespace Canonique::Tazelish
{
    /// A file compiled into the executable by //Build:embed.
    struct EmbeddedFile
    {
        const char *name;
        const unsigned char *data;
        std::size_t size;

        std::string_view
        View() const
        {
            return std::string_view(reinterpret_cast<const char *>(data), size);
        }
    };

} // namespace Canonique::Tazelish
