// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <map>

#include "Canonique/Error/Error.hpp"
#include "Canonique/Paths/Paths.hpp"
#include "Canonique/Version/Version.hpp"

namespace Canonique::Tazelish
{
    /// The recorded concrete version of each selector of one scope
    /// (Architecture.md §5.4).
    using SelectorMap = std::map<Selector, Version>;

    /// Reads selectors.json; a missing file is an empty map, anything but
    /// selector names mapped to versions is E1011.
    Result<SelectorMap>
    ReadSelectors(const ScopePaths &paths);

    /// Writes selectors.json atomically. The caller holds the scope's lock.
    Status
    WriteSelectors(const ScopePaths &paths, const SelectorMap &selectors);

} // namespace Canonique::Tazelish
