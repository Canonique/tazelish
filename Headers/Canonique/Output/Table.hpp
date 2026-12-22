// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <string>
#include <vector>

namespace Canonique::Tazelish
{
    /// Renders a decorated terminal table with tabulate (rich output only).
    std::string
    RenderRichTable(const std::vector<std::string> &headers,
                    const std::vector<std::vector<std::string>> &rows,
                    bool color);

} // namespace Canonique::Tazelish
