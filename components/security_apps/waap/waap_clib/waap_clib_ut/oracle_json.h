// JSON for request_oracle: one object per line. Bytes are base64, everything else is plain text.
#ifndef __ORACLE_JSON_H__
#define __ORACLE_JSON_H__

#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

#include "cereal/external/rapidjson/document.h"

namespace Oracle {

inline const std::string &
base64Chars()
{
    static const std::string chars = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    return chars;
}

inline std::string
encodeBase64(const std::string &data)
{
    std::string result;
    result.reserve((data.size() + 2) / 3 * 4);
    for (size_t i = 0; i < data.size(); i += 3) {
        size_t count = std::min<size_t>(data.size() - i, 3);
        uint32_t bits = 0;
        for (size_t j = 0; j < 3; j++) {
            bits = (bits << 8) | (j < count ? static_cast<unsigned char>(data[i + j]) : 0);
        }
        for (size_t j = 0; j < 4; j++) {
            result += j <= count ? base64Chars()[(bits >> (18 - 6 * j)) & 63] : '=';
        }
    }
    return result;
}

// Only the one correct way to write the bytes is accepted.
inline std::string
decodeBase64(const std::string &text)
{
    std::runtime_error invalid("a text is not valid base64");
    if (text.size() % 4 != 0) throw invalid;
    size_t length = text.size();
    for (int i = 0; i < 2 && length > 0 && text[length - 1] == '='; i++) length--;

    std::string result;
    result.reserve(text.size() / 4 * 3);
    uint32_t bits = 0;
    int bit_count = 0;
    for (size_t i = 0; i < length; i++) {
        size_t value = base64Chars().find(text[i]);
        if (value == std::string::npos) throw invalid;
        bits = (bits << 6) | value;
        bit_count += 6;
        if (bit_count >= 8) {
            bit_count -= 8;
            result += static_cast<char>((bits >> bit_count) & 255);
        }
    }
    if ((bits & ((1u << bit_count) - 1)) != 0) throw invalid;
    return result;
}

// Reads the fields of an object. A field that is missing, unknown, there twice or of the wrong type is an error.
class JsonObject
{
public:
    using Value = rapidjson::Value;

    explicit JsonObject(const Value &_value) : value(_value)
    {
        if (!value.IsObject()) throw std::runtime_error("not a JSON object");
        std::set<std::string> names;
        for (auto member = value.MemberBegin(); member != value.MemberEnd(); ++member) {
            const std::string name = nameOf(member);
            if (!names.insert(name).second) throw std::runtime_error("\"" + name + "\" is there twice");
        }
    }

    // null if there is no such field
    const Value *
    find(const std::string &name)
    {
        used.insert(name);
        for (auto member = value.MemberBegin(); member != value.MemberEnd(); ++member) {
            if (nameOf(member) == name) return &member->value;
        }
        return nullptr;
    }

    const Value &
    get(const std::string &name)
    {
        const Value *found = find(name);
        if (found == nullptr) throw std::runtime_error("\"" + name + "\" is missing");
        return *found;
    }

    bool has(const std::string &name) { return find(name) != nullptr; }

    uint64_t
    number(const std::string &name)
    {
        const Value &found = get(name);
        if (!found.IsUint64()) wrongType(name);
        return found.GetUint64();
    }

    double
    real(const std::string &name)
    {
        const Value &found = get(name);
        if (!found.IsNumber()) wrongType(name);
        return found.GetDouble();
    }

    bool
    flag(const std::string &name)
    {
        const Value &found = get(name);
        if (!found.IsBool()) wrongType(name);
        return found.GetBool();
    }

    bool flag(const std::string &name, bool otherwise) { return has(name) ? flag(name) : otherwise; }

    std::string
    text(const std::string &name)
    {
        const Value &found = get(name);
        if (!found.IsString()) wrongType(name);
        return std::string(found.GetString(), found.GetStringLength());
    }

    std::string bytes(const std::string &name) { return decodeBase64(text(name)); }

    std::vector<std::string>
    bytesList(const std::string &name)
    {
        const Value &found = get(name);
        if (!found.IsArray()) wrongType(name);
        std::vector<std::string> result;
        for (auto item = found.Begin(); item != found.End(); ++item) {
            if (!item->IsString()) wrongType(name);
            result.push_back(decodeBase64(std::string(item->GetString(), item->GetStringLength())));
        }
        return result;
    }

    // Must be called after the last field.
    void
    finish() const
    {
        for (auto member = value.MemberBegin(); member != value.MemberEnd(); ++member) {
            if (used.count(nameOf(member)) == 0) {
                throw std::runtime_error("\"" + nameOf(member) + "\" is not a known field here");
            }
        }
    }

private:
    static std::string
    nameOf(const Value::ConstMemberIterator &member)
    {
        return std::string(member->name.GetString(), member->name.GetStringLength());
    }

    static void
    wrongType(const std::string &name)
    {
        throw std::runtime_error("\"" + name + "\" has the wrong type");
    }

    const Value &value;
    std::set<std::string> used;
};

inline std::string jsonFlag(bool value) { return value ? "true" : "false"; }

inline std::string
jsonNumber(double value)
{
    if (!std::isfinite(value)) return "null";
    char buffer[40];
    snprintf(buffer, sizeof(buffer), "%.17g", value);
    return buffer;
}

inline std::string jsonBytes(const std::string &value) { return "\"" + encodeBase64(value) + "\""; }

inline std::string
jsonText(const std::string &value)
{
    std::string result = "\"";
    for (char c : value) {
        unsigned char code = c;
        if (code == '"' || code == '\\') {
            result += '\\';
            result += c;
        } else if (code < 0x20 || code > 0x7e) {
            char buffer[8];
            snprintf(buffer, sizeof(buffer), "\\u%04x", code);
            result += buffer;
        } else {
            result += c;
        }
    }
    return result + "\"";
}

template <typename Items, typename Print>
std::string
jsonList(const Items &items, Print print)
{
    std::string result = "[";
    for (const auto &item : items) {
        if (result.size() > 1) result += ',';
        result += print(item);
    }
    return result + "]";
}

template <typename Items>
std::string jsonBytesList(const Items &items) { return jsonList(items, jsonBytes); }

// For lists whose order depends on the C++ library.
inline std::string
jsonSortedBytesList(std::vector<std::string> items)
{
    std::sort(items.begin(), items.end());
    return jsonBytesList(items);
}

// The patterns that were found: name and matches.
template <typename Patterns>
std::string
jsonPatterns(const Patterns &patterns)
{
    std::string result;
    for (const auto &pattern : patterns) {
        if (!result.empty()) result += ',';
        result += jsonText(pattern.first) + ":" + jsonSortedBytesList(pattern.second);
    }
    return "{" + result + "}";
}

std::string sha256(const std::string &data);

} // namespace Oracle

#endif // __ORACLE_JSON_H__
