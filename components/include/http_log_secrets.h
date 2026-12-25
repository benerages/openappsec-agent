// Added in the fork benerages/openappsec-agent, see README.md.
// Licensed under the Apache License, Version 2.0 (the "License");
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

#ifndef __HTTP_LOG_SECRETS_H__
#define __HTTP_LOG_SECRETS_H__

#include <algorithm>
#include <cctype>
#include <string>

// Whoever reads a log must not be able to use the sessions and tokens of the requests in it. openappsec-ui has the same
// lists in log_secrets.py.
namespace HttpLogSecrets
{

static const char * const masked = "***";

inline std::string
lowercase(std::string text)
{
    std::transform(text.begin(), text.end(), text.begin(), [] (unsigned char c) { return std::tolower(c); });
    return text;
}

inline bool
isSecretHeader(const std::string &name)
{
    static const char * const parts[] = { // in names with "-" instead of "_"
        "authorization", "authentication", "cookie", "token", "secret", "password", "passwd", "api-key", "apikey",
        "x-auth-", "session", "jwt", "credential", "csrf", "xsrf", "access-key", "subscription-key", "functions-key"
    };
    std::string lower = lowercase(name);
    std::replace(lower.begin(), lower.end(), '_', '-');
    return lower == "x-auth" || std::any_of(std::begin(parts), std::end(parts), [&lower] (const char *part) {
        return lower.find(part) != std::string::npos;
    });
}

// The name of a parameter as in the URL, also in the forms "user[password]" and "user.password"
inline bool
isSecretParameter(const std::string &name)
{
    static const char * const names[] = { // in names with "_" instead of "-"
        "auth", "authorization", "jwt", "session", "sid", "sig", "pass", "pwd"
    };
    static const char * const ends[] = {
        "token", "secret", "signature", "sessionid", "session_id", "sessid", "api_key", "apikey", "csrf", "xsrf",
        "secret_key", "secretkey", "access_key", "accesskey", "client_assertion"
    };

    std::string text;
    text.reserve(name.size() + 1);
    for (size_t i = 0; i < name.size(); i++) {
        unsigned char c = name[i];
        if (
            c == '%' && i + 2 < name.size() &&
            std::isxdigit(static_cast<unsigned char>(name[i + 1])) &&
            std::isxdigit(static_cast<unsigned char>(name[i + 2]))
        ) {
            c = std::stoi(name.substr(i + 1, 2), nullptr, 16);
            i += 2;
        }
        text += c == '-' ? '_' : std::tolower(c);
    }
    text += '.';

    static const std::string separators("[].+ \t\r\n\v\f");
    size_t start = 0;
    for (size_t i = 0; i < text.size(); i++) {
        if (separators.find(text[i]) == std::string::npos) continue;
        const std::string part = text.substr(start, i - start);
        start = i + 1;
        if (part.find("password") != std::string::npos || part.find("passwd") != std::string::npos) return true;
        if (std::any_of(std::begin(names), std::end(names), [&part] (const char *known) { return part == known; })) {
            return true;
        }
        if (std::any_of(std::begin(ends), std::end(ends), [&part] (const std::string &end) {
            return part.size() >= end.size() && part.compare(part.size() - end.size(), end.size(), end) == 0;
        })) {
            return true;
        }
    }
    return false;
}

// "https://user:password@host"; within a query, "&" ends the address
inline std::string
withoutUserinfo(const std::string &text, bool in_query)
{
    std::string result;
    result.reserve(text.size());
    static const std::string ends("/?# \t\r\n\v\f\"<>");
    size_t copied = 0;
    for (size_t found = text.find("://"); found != std::string::npos; found = text.find("://", found)) {
        found += 3;
        size_t at = std::string::npos;
        size_t i = found;
        for (; i < text.size() && ends.find(text[i]) == std::string::npos; i++) {
            if (in_query && text[i] == '&') break;
            if (text[i] == '@') at = i;
        }
        if (at != std::string::npos) {
            result.append(text, copied, found - copied).append(masked);
            copied = at;
        }
        found = i > found && text[i - 1] == ':' ? i - 1 : i; // it may belong to the next "://"
    }
    return result.append(text, copied, std::string::npos);
}

// The parameters from "start" on. Some applications also separate them with ";", and a "?" may start another address;
// but both may be part of a value, so a credential reaches to the next "&".
inline std::string
parametersForLog(const std::string &text, size_t start)
{
    std::string result = text.substr(0, start);
    result.reserve(text.size());
    while (start <= text.size()) {
        const size_t end = std::min(text.find_first_of("&#", start), text.size());
        size_t kept = end;
        bool is_secret = false;
        size_t name = start;
        size_t equals = std::string::npos;
        for (size_t i = start; i < end; i++) {
            if (text[i] == ';' || text[i] == '?') {
                name = i + 1;
                equals = std::string::npos;
            } else if (text[i] == '=' && equals == std::string::npos) {
                equals = i;
                is_secret = isSecretParameter(text.substr(name, equals - name));
                if (is_secret) {
                    kept = equals + 1;
                    break;
                }
            }
        }
        result.append(text, start, kept - start);
        if (is_secret) result.append(masked);
        if (end < text.size()) result += text[end];
        start = end + 1;
    }
    return result;
}

// The query of a URL, without the "?"
inline std::string
queryForLog(const std::string &query)
{
    return parametersForLog(withoutUserinfo(query, true), 0);
}

// A URL or its path; parameters are what follows the first "?", ";" or "#"
inline std::string
urlForLog(const std::string &url)
{
    const size_t query = std::min(url.find_first_of("?#"), url.size());
    const std::string text = withoutUserinfo(url.substr(0, query), false) + withoutUserinfo(url.substr(query), true);
    const size_t start = text.find_first_of("?;#");
    return start == std::string::npos ? text : parametersForLog(text, start + 1);
}

// A line of the error log of nginx, with fields such as: request: "GET /path?query HTTP/1.1", referrer: "address".
// nginx does not escape quotes in them, so only a quote before a comma, a space or the end closes a field.
inline std::string
messageForLog(const std::string &message)
{
    static const std::string separators(" \t\r\n\v\f\"");
    const size_t size = message.size();
    std::string result;
    result.reserve(size);
    for (size_t start = 0; start < size;) {
        size_t end = std::min(message.find_first_of(separators, start), size);
        result += urlForLog(message.substr(start, end - start));
        if (end == size) break;
        result += message[end];
        start = end + 1;
        if (message[end] != '"') continue;

        end = std::min(message.find('"', start), size);
        while (end + 1 < size && message[end + 1] != ',' && message[end + 1] != ' ') {
            end = std::min(message.find('"', end + 1), size);
        }
        const std::string field = message.substr(start, end - start);
        const size_t protocol = std::min(field.rfind(" HTTP/"), field.size());
        result.append(urlForLog(field.substr(0, protocol))).append(field, protocol, std::string::npos);
        if (end < size) result += '"';
        start = end + 1;
    }
    return result;
}

inline std::string
headerForLog(const std::string &name, const std::string &value)
{
    return isSecretHeader(name) ? masked : urlForLog(value);
}

// What tells the clients apart can be a session cookie or an API key. The attachment sets this value then.
static const char * const source_identifier_is_secret = "sourceIdentifierIsSecret";

template <typename Environment>
std::string
sourceIdentifierForLog(Environment *env, const std::string &source_identifier)
{
    auto is_secret = env->template get<bool>(source_identifier_is_secret);
    return is_secret.ok() && is_secret.unpack() ? masked : source_identifier;
}

} // namespace HttpLogSecrets

#endif // __HTTP_LOG_SECRETS_H__
