// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <chrono>
#include <fmt/format.h>

#include "Canonique/Time/Time.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        // Howard Hinnant's days_from_civil and civil_from_days.
        std::int64_t
        DaysFromCivil(std::int64_t year, unsigned month, unsigned day)
        {
            year -= month <= 2 ? 1 : 0;
            const std::int64_t era = (year >= 0 ? year : year - 399) / 400;
            const auto yearOfEra = static_cast<unsigned>(year - era * 400);
            const unsigned marchBased
                = month > 2 ? month - 3 : month + 9; // March is month 0.
            const unsigned dayOfYear = (153 * marchBased + 2) / 5 + day - 1;
            const unsigned dayOfEra
                = yearOfEra * 365 + yearOfEra / 4 - yearOfEra / 100 + dayOfYear;
            return era * 146097 + static_cast<std::int64_t>(dayOfEra) - 719468;
        }

        void
        CivilFromDays(std::int64_t days,
                      std::int64_t &year,
                      unsigned &month,
                      unsigned &day)
        {
            days += 719468;
            const std::int64_t era
                = (days >= 0 ? days : days - 146096) / 146097;
            const auto dayOfEra = static_cast<unsigned>(days - era * 146097);
            const unsigned yearOfEra = (dayOfEra - dayOfEra / 1460
                                        + dayOfEra / 36524 - dayOfEra / 146096)
                                       / 365;
            year = static_cast<std::int64_t>(yearOfEra) + era * 400;
            const unsigned dayOfYear
                = dayOfEra
                  - (365 * yearOfEra + yearOfEra / 4 - yearOfEra / 100);
            const unsigned mp = (5 * dayOfYear + 2) / 153;
            day = dayOfYear - (153 * mp + 2) / 5 + 1;
            month = mp < 10 ? mp + 3 : mp - 9;
            year += month <= 2 ? 1 : 0;
        }

        bool
        Digits(std::string_view text,
               std::size_t offset,
               std::size_t count,
               unsigned &value)
        {
            value = 0;
            for (std::size_t i = 0; i < count; ++i)
            {
                const char c = text[offset + i];
                if (c < '0' || c > '9')
                {
                    return false;
                }
                value = value * 10 + static_cast<unsigned>(c - '0');
            }
            return true;
        }

        bool
        IsLeap(unsigned year)
        {
            return (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
        }
    } // namespace

    std::optional<UnixTime>
    ParseRfc3339Utc(std::string_view text)
    {
        if (text.size() < 20 || text[4] != '-' || text[7] != '-'
            || text[10] != 'T' || text[13] != ':' || text[16] != ':'
            || text.back() != 'Z')
        {
            return std::nullopt;
        }
        unsigned year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
        if (!Digits(text, 0, 4, year) || !Digits(text, 5, 2, month)
            || !Digits(text, 8, 2, day) || !Digits(text, 11, 2, hour)
            || !Digits(text, 14, 2, minute) || !Digits(text, 17, 2, second))
        {
            return std::nullopt;
        }
        if (text.size() > 20)
        {
            // Optional fraction: ".d+" before the Z.
            if (text[19] != '.' || text.size() < 22)
            {
                return std::nullopt;
            }
            for (std::size_t i = 20; i + 1 < text.size(); ++i)
            {
                if (text[i] < '0' || text[i] > '9')
                {
                    return std::nullopt;
                }
            }
        }
        static constexpr unsigned daysInMonth[]
            = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
        if (month < 1 || month > 12 || day < 1 || hour > 23 || minute > 59
            || second > 59)
        {
            return std::nullopt;
        }
        const unsigned maximumDay
            = daysInMonth[month - 1] + (month == 2 && IsLeap(year) ? 1 : 0);
        if (day > maximumDay)
        {
            return std::nullopt;
        }
        const std::int64_t days = DaysFromCivil(year, month, day);
        return days * 86400 + static_cast<std::int64_t>(hour) * 3600
               + static_cast<std::int64_t>(minute) * 60 + second;
    }

    std::string
    FormatRfc3339Utc(UnixTime time)
    {
        std::int64_t days = time / 86400;
        std::int64_t seconds = time % 86400;
        if (seconds < 0)
        {
            seconds += 86400;
            --days;
        }
        std::int64_t year = 0;
        unsigned month = 0, day = 0;
        CivilFromDays(days, year, month, day);
        return fmt::format("{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
                           year,
                           month,
                           day,
                           seconds / 3600,
                           (seconds / 60) % 60,
                           seconds % 60);
    }

    UnixTime
    CurrentUnixTime()
    {
        return std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::system_clock::now().time_since_epoch())
            .count();
    }

} // namespace Canonique::Tazelish
