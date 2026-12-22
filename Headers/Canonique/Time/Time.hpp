// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace Canonique::Tazelish
{
    /// Seconds since the Unix epoch, UTC.
    using UnixTime = std::int64_t;

    /// Parses an RFC 3339 UTC timestamp: YYYY-MM-DDTHH:MM:SS with optional
    /// fractional seconds and a mandatory Z.
    std::optional<UnixTime>
    ParseRfc3339Utc(std::string_view text);
    std::string
    FormatRfc3339Utc(UnixTime time);
    UnixTime
    CurrentUnixTime();

} // namespace Canonique::Tazelish
