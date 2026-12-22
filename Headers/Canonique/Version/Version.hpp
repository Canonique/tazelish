// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <variant>

#include "Canonique/Error/Error.hpp"

namespace Canonique::Tazelish
{
    enum class PrereleaseKind : std::uint8_t
    {
        kNone,
        kAlpha,
        kBeta,
        kRc,
    };

    /// A Tazel or Tazelish version in the supported grammar (Architecture.md
    /// §4.1): MAJOR.MINOR.PATCH with an optional -alpha.N, -beta.N or -rc.N.
    /// Numbers have no leading zeros and are at most 65535, the range of the
    /// pinned Neargye/semver comparison.
    struct Version
    {
        std::uint16_t major = 0;
        std::uint16_t minor = 0;
        std::uint16_t patch = 0;
        PrereleaseKind prerelease = PrereleaseKind::kNone;
        std::uint16_t number = 0;

        bool
        IsPrerelease() const
        {
            return prerelease != PrereleaseKind::kNone;
        }
    };

    /// Strict parse; the error is E1001.
    Result<Version>
    ParseVersion(std::string_view text);
    std::string
    ToString(const Version &version);
    /// SemVer 2.0.0 precedence: negative, zero or positive.
    int
    Compare(const Version &left, const Version &right);

    inline bool
    operator==(const Version &l, const Version &r)
    {
        return Compare(l, r) == 0;
    }
    inline bool
    operator!=(const Version &l, const Version &r)
    {
        return Compare(l, r) != 0;
    }
    inline bool
    operator<(const Version &l, const Version &r)
    {
        return Compare(l, r) < 0;
    }
    inline bool
    operator>(const Version &l, const Version &r)
    {
        return Compare(l, r) > 0;
    }

    /// The seven case-sensitive selectors (Architecture.md §4.1).
    enum class Selector : std::uint8_t
    {
        kStable,
        kRolling,
        kLts,
        kElts,
        kAlpha,
        kBeta,
        kRc,
    };

    inline constexpr std::array<Selector, 7> kAllSelectors
        = { Selector::kStable, Selector::kRolling, Selector::kLts,
            Selector::kElts,   Selector::kAlpha,   Selector::kBeta,
            Selector::kRc };

    std::string_view
    SelectorName(Selector selector);
    std::optional<Selector>
    ParseSelector(std::string_view text);
    /// Whether the selector picks prereleases (alpha, beta, rc) rather than
    /// stable releases.
    bool
    IsPrereleaseSelector(Selector selector);

    /// A version request: a concrete version or a selector.
    struct VersionRequest
    {
        std::variant<Version, Selector> value;

        bool
        IsSelector() const
        {
            return std::holds_alternative<Selector>(value);
        }
        const Version *
        AsVersion() const
        {
            return std::get_if<Version>(&value);
        }
        const Selector *
        AsSelector() const
        {
            return std::get_if<Selector>(&value);
        }
    };

    Result<VersionRequest>
    ParseRequest(std::string_view text);
    std::string
    ToString(const VersionRequest &request);

} // namespace Canonique::Tazelish
