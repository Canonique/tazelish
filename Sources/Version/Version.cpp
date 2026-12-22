// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <fmt/format.h>
#include <semver.hpp>

#include "Canonique/Text/Text.hpp"
#include "Canonique/Version/Version.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        std::optional<std::uint16_t>
        ParseComponent(std::string_view text)
        {
            const auto value = ParseDecimal(text, 65535);
            if (!value)
            {
                return std::nullopt;
            }
            return static_cast<std::uint16_t>(*value);
        }

        semver::version
        ToSemver(const Version &version)
        {
            semver::prerelease kind = semver::prerelease::none;
            std::optional<std::uint16_t> number;
            switch (version.prerelease)
            {
                case PrereleaseKind::kNone:
                    break;
                case PrereleaseKind::kAlpha:
                    kind = semver::prerelease::alpha;
                    number = version.number;
                    break;
                case PrereleaseKind::kBeta:
                    kind = semver::prerelease::beta;
                    number = version.number;
                    break;
                case PrereleaseKind::kRc:
                    kind = semver::prerelease::rc;
                    number = version.number;
                    break;
            }
            return semver::version{ version.major,
                                    version.minor,
                                    version.patch,
                                    kind,
                                    number };
        }
    } // namespace

    Result<Version>
    ParseVersion(std::string_view text)
    {
        const auto invalid = [&] {
            return Fail(Diag::kInvalidVersion,
                        fmt::format("'{}' is not a valid version", text));
        };
        std::string_view core = text;
        std::string_view pre;
        if (const auto dash = text.find('-'); dash != std::string_view::npos)
        {
            core = text.substr(0, dash);
            pre = text.substr(dash + 1);
            if (pre.empty())
            {
                return invalid();
            }
        }
        const auto parts = Split(core, '.');
        if (parts.size() != 3)
        {
            return invalid();
        }
        Version version;
        const auto major = ParseComponent(parts[0]);
        const auto minor = ParseComponent(parts[1]);
        const auto patch = ParseComponent(parts[2]);
        if (!major || !minor || !patch)
        {
            return invalid();
        }
        version.major = *major;
        version.minor = *minor;
        version.patch = *patch;
        if (!pre.empty())
        {
            const auto preParts = Split(pre, '.');
            if (preParts.size() != 2)
            {
                return invalid();
            }
            if (preParts[0] == "alpha")
            {
                version.prerelease = PrereleaseKind::kAlpha;
            }
            else if (preParts[0] == "beta")
            {
                version.prerelease = PrereleaseKind::kBeta;
            }
            else if (preParts[0] == "rc")
            {
                version.prerelease = PrereleaseKind::kRc;
            }
            else
            {
                return invalid();
            }
            const auto number = ParseComponent(preParts[1]);
            if (!number)
            {
                return invalid();
            }
            version.number = *number;
        }
        return version;
    }

    std::string
    ToString(const Version &version)
    {
        std::string text = fmt::format("{}.{}.{}",
                                       version.major,
                                       version.minor,
                                       version.patch);
        switch (version.prerelease)
        {
            case PrereleaseKind::kNone:
                break;
            case PrereleaseKind::kAlpha:
                text += fmt::format("-alpha.{}", version.number);
                break;
            case PrereleaseKind::kBeta:
                text += fmt::format("-beta.{}", version.number);
                break;
            case PrereleaseKind::kRc:
                text += fmt::format("-rc.{}", version.number);
                break;
        }
        return text;
    }

    int
    Compare(const Version &left, const Version &right)
    {
        return ToSemver(left).compare(ToSemver(right));
    }

    std::string_view
    SelectorName(Selector selector)
    {
        switch (selector)
        {
            case Selector::kStable:
                return "stable";
            case Selector::kRolling:
                return "rolling";
            case Selector::kLts:
                return "lts";
            case Selector::kElts:
                return "elts";
            case Selector::kAlpha:
                return "alpha";
            case Selector::kBeta:
                return "beta";
            case Selector::kRc:
                return "rc";
        }
        return "stable";
    }

    std::optional<Selector>
    ParseSelector(std::string_view text)
    {
        for (const auto selector : kAllSelectors)
        {
            if (SelectorName(selector) == text)
            {
                return selector;
            }
        }
        return std::nullopt;
    }

    bool
    IsPrereleaseSelector(Selector selector)
    {
        return selector == Selector::kAlpha || selector == Selector::kBeta
               || selector == Selector::kRc;
    }

    Result<VersionRequest>
    ParseRequest(std::string_view text)
    {
        if (const auto selector = ParseSelector(text))
        {
            return VersionRequest{ *selector };
        }
        auto version = ParseVersion(text);
        if (!version)
        {
            return Fail(
                Diag::kInvalidVersion,
                fmt::format("'{}' is neither a valid version nor a selector "
                            "(rolling, lts, elts, stable, alpha, beta, rc)",
                            text));
        }
        return VersionRequest{ *version };
    }

    std::string
    ToString(const VersionRequest &request)
    {
        if (const auto *selector = request.AsSelector())
        {
            return std::string(SelectorName(*selector));
        }
        return ToString(*request.AsVersion());
    }

} // namespace Canonique::Tazelish
