// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <fmt/format.h>

#include "Canonique/Json/Json.hpp"
#include "Canonique/Store/Selectors.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    Result<SelectorMap>
    ReadSelectors(const ScopePaths &paths)
    {
        SelectorMap selectors;
        const fs::path file = paths.SelectorsFile();
        if (!PathExists(file))
        {
            return selectors;
        }
        const auto invalid = [&] {
            return Fail(
                Diag::kInvalidSelectorState,
                fmt::format("{} is damaged: it must map selectors to versions",
                            PathText(file)));
        };
        auto content = ReadFileLimited(file, 65536);
        if (!content)
        {
            return Fail(content.error());
        }
        auto document = JsonDocument::Parse(*content);
        if (!document || !document->Root().IsObject())
        {
            return invalid();
        }
        for (const auto &[name, value] : document->Root().Members())
        {
            const auto selector = ParseSelector(name);
            const auto text = value.String();
            if (!selector || !text)
            {
                return invalid();
            }
            const auto version = ParseVersion(*text);
            // A record that names the wrong kind of release would let a
            // prerelease run as a stable one.
            const auto kind = [](Selector s) {
                return s == Selector::kAlpha  ? PrereleaseKind::kAlpha
                       : s == Selector::kBeta ? PrereleaseKind::kBeta
                       : s == Selector::kRc   ? PrereleaseKind::kRc
                                              : PrereleaseKind::kNone;
            };
            if (!version || version->prerelease != kind(*selector))
            {
                return invalid();
            }
            selectors.emplace(*selector, *version);
        }
        return selectors;
    }

    Status
    WriteSelectors(const ScopePaths &paths, const SelectorMap &selectors)
    {
        std::string json = "{";
        bool first = true;
        for (const auto &[selector, version] : selectors)
        {
            json += first ? "\n" : ",\n";
            first = false;
            json += fmt::format("    {}: {}",
                                JsonString(SelectorName(selector)),
                                JsonString(ToString(version)));
        }
        json += "\n}\n";
        return WriteFileAtomic(paths.SelectorsFile(), json, paths.IsPrivate());
    }

} // namespace Canonique::Tazelish
