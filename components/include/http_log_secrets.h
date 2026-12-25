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
    static const char * const parts[] = {
        "authorization", "cookie", "token", "secret", "password", "passwd", "api-key", "apikey", "x-auth-", "session",
        "jwt", "credential"
    };
    const std::string lower = lowercase(name);
    return std::any_of(std::begin(parts), std::end(parts), [&lower] (const char *part) {
        return lower.find(part) != std::string::npos;
    });
}

inline bool
isSecretParameter(const std::string &name)
{
    static const char * const names[] = {
        "auth", "authorization", "token", "access_token", "id_token", "refresh_token", "auth_token", "api_key",
        "apikey", "api-key", "password", "passwd", "secret", "client_secret", "jwt", "session", "sessionid",
        "session_id"
    };
    const std::string lower = lowercase(name);
    return std::any_of(std::begin(names), std::end(names), [&lower] (const char *known) { return lower == known; });
}

// The query of a URL, without the "?"
inline std::string
queryForLog(const std::string &query)
{
    std::string result;
    result.reserve(query.size());
    for (size_t start = 0; start <= query.size();) {
        const size_t end = std::min(query.find('&', start), query.size());
        const size_t equals = query.find('=', start);
        if (equals < end && isSecretParameter(query.substr(start, equals - start))) {
            result.append(query, start, equals + 1 - start).append(masked);
        } else {
            result.append(query, start, end - start);
        }
        if (end < query.size()) result += '&';
        start = end + 1;
    }
    return result;
}

inline std::string
headerForLog(const std::string &name, const std::string &value)
{
    if (isSecretHeader(name)) return masked;
    // an address, such as in Referer
    const size_t question_mark = value.find('?');
    if (question_mark == std::string::npos) return value;
    const size_t query = question_mark + 1;
    const size_t fragment = std::min(value.find('#', query), value.size());
    return value.substr(0, query) + queryForLog(value.substr(query, fragment - query)) + value.substr(fragment);
}

} // namespace HttpLogSecrets

#endif // __HTTP_LOG_SECRETS_H__
