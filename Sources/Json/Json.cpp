// SPDX-FileCopyrightText: 2026 Canonique <contact@canonique.co>
// SPDX-License-Identifier: MIT

#include <fmt/format.h>
#include <set>
#include <yyjson.h>

#include "Canonique/Json/Json.hpp"
#include "Canonique/Text/Text.hpp"

namespace Canonique::Tazelish
{
    namespace
    {
        bool
        HasDuplicateKeys(yyjson_val *value, int depth)
        {
            if (depth > 64)
            {
                return true; // Deeper than any Tazelish document; treat as
                             // invalid.
            }
            if (yyjson_is_obj(value))
            {
                std::set<std::string_view> keys;
                yyjson_obj_iter iterator = yyjson_obj_iter_with(value);
                yyjson_val *key = nullptr;
                while ((key = yyjson_obj_iter_next(&iterator)) != nullptr)
                {
                    const std::string_view name(yyjson_get_str(key),
                                                yyjson_get_len(key));
                    if (!keys.insert(name).second)
                    {
                        return true;
                    }
                    if (HasDuplicateKeys(yyjson_obj_iter_get_val(key),
                                         depth + 1))
                    {
                        return true;
                    }
                }
            }
            else if (yyjson_is_arr(value))
            {
                yyjson_arr_iter iterator = yyjson_arr_iter_with(value);
                yyjson_val *element = nullptr;
                while ((element = yyjson_arr_iter_next(&iterator)) != nullptr)
                {
                    if (HasDuplicateKeys(element, depth + 1))
                    {
                        return true;
                    }
                }
            }
            return false;
        }
    } // namespace

    bool
    JsonValue::IsNull() const
    {
        return value_ != nullptr && yyjson_is_null(value_);
    }

    bool
    JsonValue::IsObject() const
    {
        return value_ != nullptr && yyjson_is_obj(value_);
    }

    bool
    JsonValue::IsArray() const
    {
        return value_ != nullptr && yyjson_is_arr(value_);
    }

    bool
    JsonValue::IsString() const
    {
        return value_ != nullptr && yyjson_is_str(value_);
    }

    std::optional<std::string_view>
    JsonValue::String() const
    {
        if (!IsString())
        {
            return std::nullopt;
        }
        return std::string_view(yyjson_get_str(value_), yyjson_get_len(value_));
    }

    std::optional<std::uint64_t>
    JsonValue::Unsigned() const
    {
        if (value_ == nullptr)
        {
            return std::nullopt;
        }
        if (yyjson_is_uint(value_))
        {
            return yyjson_get_uint(value_);
        }
        if (yyjson_is_sint(value_) && yyjson_get_sint(value_) >= 0)
        {
            return static_cast<std::uint64_t>(yyjson_get_sint(value_));
        }
        return std::nullopt;
    }

    JsonValue
    JsonValue::Member(std::string_view key) const
    {
        if (!IsObject())
        {
            return JsonValue();
        }
        return JsonValue(yyjson_obj_getn(value_, key.data(), key.size()));
    }

    std::vector<std::pair<std::string_view, JsonValue>>
    JsonValue::Members() const
    {
        std::vector<std::pair<std::string_view, JsonValue>> members;
        if (!IsObject())
        {
            return members;
        }
        yyjson_obj_iter iterator = yyjson_obj_iter_with(value_);
        yyjson_val *key = nullptr;
        while ((key = yyjson_obj_iter_next(&iterator)) != nullptr)
        {
            members.emplace_back(
                std::string_view(yyjson_get_str(key), yyjson_get_len(key)),
                JsonValue(yyjson_obj_iter_get_val(key)));
        }
        return members;
    }

    std::vector<JsonValue>
    JsonValue::Elements() const
    {
        std::vector<JsonValue> elements;
        if (!IsArray())
        {
            return elements;
        }
        yyjson_arr_iter iterator = yyjson_arr_iter_with(value_);
        yyjson_val *element = nullptr;
        while ((element = yyjson_arr_iter_next(&iterator)) != nullptr)
        {
            elements.emplace_back(element);
        }
        return elements;
    }

    Result<JsonDocument>
    JsonDocument::Parse(std::string_view text)
    {
        yyjson_read_err error{};
        yyjson_doc *document = yyjson_read_opts(const_cast<char *>(text.data()),
                                                text.size(),
                                                YYJSON_READ_NOFLAG,
                                                nullptr,
                                                &error);
        if (document == nullptr)
        {
            return Fail(Diag::kMalformedJson,
                        fmt::format("invalid JSON at byte {}: {}",
                                    error.pos,
                                    error.msg));
        }
        JsonDocument result;
        result.document_ = document;
        if (HasDuplicateKeys(yyjson_doc_get_root(document), 0))
        {
            return Fail(
                Diag::kMalformedJson,
                "the JSON document has duplicate keys or is nested too deeply");
        }
        return result;
    }

    JsonDocument::JsonDocument(JsonDocument &&other) noexcept
        : document_(other.document_)
    {
        other.document_ = nullptr;
    }

    JsonDocument &
    JsonDocument::operator=(JsonDocument &&other) noexcept
    {
        if (this != &other)
        {
            if (document_ != nullptr)
            {
                yyjson_doc_free(document_);
            }
            document_ = other.document_;
            other.document_ = nullptr;
        }
        return *this;
    }

    JsonDocument::~JsonDocument()
    {
        if (document_ != nullptr)
        {
            yyjson_doc_free(document_);
        }
    }

    JsonValue
    JsonDocument::Root() const
    {
        return JsonValue(document_ != nullptr ? yyjson_doc_get_root(document_)
                                              : nullptr);
    }

    void
    JsonObjectWriter::Key(std::string_view key)
    {
        text_ += text_.empty() ? "{" : ",";
        text_ += JsonString(key);
        text_ += ':';
    }

    JsonObjectWriter &
    JsonObjectWriter::Add(std::string_view key, std::string_view value)
    {
        Key(key);
        text_ += JsonString(value);
        return *this;
    }

    JsonObjectWriter &
    JsonObjectWriter::Add(std::string_view key, std::uint64_t value)
    {
        Key(key);
        text_ += std::to_string(value);
        return *this;
    }

    JsonObjectWriter &
    JsonObjectWriter::Add(std::string_view key, std::int64_t value)
    {
        Key(key);
        text_ += std::to_string(value);
        return *this;
    }

    JsonObjectWriter &
    JsonObjectWriter::Add(std::string_view key, bool value)
    {
        Key(key);
        text_ += value ? "true" : "false";
        return *this;
    }

    JsonObjectWriter &
    JsonObjectWriter::AddNull(std::string_view key)
    {
        Key(key);
        text_ += "null";
        return *this;
    }

    JsonObjectWriter &
    JsonObjectWriter::AddRaw(std::string_view key, std::string_view json)
    {
        Key(key);
        text_ += json;
        return *this;
    }

    JsonObjectWriter &
    JsonObjectWriter::AddStrings(std::string_view key,
                                 const std::vector<std::string> &values)
    {
        Key(key);
        text_ += '[';
        for (std::size_t i = 0; i < values.size(); ++i)
        {
            if (i != 0)
            {
                text_ += ',';
            }
            text_ += JsonString(values[i]);
        }
        text_ += ']';
        return *this;
    }

    std::string
    JsonObjectWriter::Finish() const
    {
        return text_.empty() ? "{}" : text_ + "}";
    }

} // namespace Canonique::Tazelish
