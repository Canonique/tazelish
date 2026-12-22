// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

// The only translation unit compiled with exceptions: tabulate reports misuse
// by throwing. Nothing thrown here escapes, because the function catches
// everything and falls back to plain text.

#include <sstream>
#include <tabulate/tabulate.hpp>

#include "Canonique/Output/Table.hpp"

namespace Canonique::Tazelish
{
    std::string
    RenderRichTable(const std::vector<std::string> &headers,
                    const std::vector<std::vector<std::string>> &rows,
                    bool color)
    {
        try
        {
            tabulate::Table table;
            tabulate::Table::Row_t header(headers.begin(), headers.end());
            table.add_row(header);
            for (const auto &row : rows)
            {
                table.add_row(tabulate::Table::Row_t(row.begin(), row.end()));
            }
            if (color)
            {
                table[0].format().font_style({ tabulate::FontStyle::bold });
            }
            std::ostringstream stream;
            stream << table;
            return stream.str();
        }
        catch (...)
        {
            std::string text;
            for (std::size_t i = 0; i < headers.size(); ++i)
            {
                text += (i != 0 ? "\t" : "") + headers[i];
            }
            text += '\n';
            for (const auto &row : rows)
            {
                for (std::size_t i = 0; i < row.size(); ++i)
                {
                    text += (i != 0 ? "\t" : "") + row[i];
                }
                text += '\n';
            }
            return text;
        }
    }

} // namespace Canonique::Tazelish
