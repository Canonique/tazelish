// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#include "Canonique/Error/Error.hpp"

struct yyjson_doc;
struct yyjson_val;

namespace Canonique::Tazelish
{
    /// A read-only view of a JSON value inside a JsonDocument.
    class JsonValue
    {
    public:
        JsonValue() = default;
        explicit JsonValue(yyjson_val *value)
            : value_(value)
        {}

        bool
        Exists() const
        {
            return value_ != nullptr;
        }
        bool
        IsNull() const;
        bool
        IsObject() const;
        bool
        IsArray() const;
        bool
        IsString() const;
        std::optional<std::string_view>
        String() const;
        /// An unsigned integer (JSON numbers without fraction or exponent, not
        /// negative).
        std::optional<std::uint64_t>
        Unsigned() const;
        /// The member of an object, or a non-existing value.
        JsonValue
        Member(std::string_view key) const;
        std::vector<std::pair<std::string_view, JsonValue>>
        Members() const;
        std::vector<JsonValue>
        Elements() const;

    private:
        yyjson_val *value_ = nullptr;
    };

    /// An immutable parsed JSON document. Parsing is strict RFC 8259: no
    /// comments, trailing commas, NaN or Infinity. Objects with duplicate keys
    /// anywhere in the document are rejected.
    class JsonDocument
    {
    public:
        static Result<JsonDocument>
        Parse(std::string_view text);
        JsonDocument(JsonDocument &&other) noexcept;
        JsonDocument &
        operator=(JsonDocument &&other) noexcept;
        JsonDocument(const JsonDocument &) = delete;
        JsonDocument &
        operator=(const JsonDocument &) = delete;
        ~JsonDocument();

        JsonValue
        Root() const;

    private:
        JsonDocument() = default;
        yyjson_doc *document_ = nullptr;
    };

    /// Builds one JSON object as text, in insertion order.
    class JsonObjectWriter
    {
    public:
        JsonObjectWriter &
        Add(std::string_view key, std::string_view value);
        JsonObjectWriter &
        Add(std::string_view key, const char *value)
        {
            return Add(key, std::string_view(value));
        }
        JsonObjectWriter &
        Add(std::string_view key, std::uint64_t value);
        JsonObjectWriter &
        Add(std::string_view key, std::int64_t value);
        JsonObjectWriter &
        Add(std::string_view key, int value)
        {
            return Add(key, static_cast<std::int64_t>(value));
        }
        JsonObjectWriter &
        Add(std::string_view key, bool value);
        JsonObjectWriter &
        AddNull(std::string_view key);
        /// Adds a member whose value is already serialized JSON.
        JsonObjectWriter &
        AddRaw(std::string_view key, std::string_view json);
        JsonObjectWriter &
        AddStrings(std::string_view key,
                   const std::vector<std::string> &values);
        std::string
        Finish() const;

    private:
        void
        Key(std::string_view key);
        std::string text_;
    };

} // namespace Canonique::Tazelish
