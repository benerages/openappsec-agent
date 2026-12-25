#include "http_log_secrets.h"

#include "cptest.h"

using namespace std;
using namespace testing;

TEST(HttpLogSecrets, HeadersWithCredentials)
{
    for (const char *name : {
        "authorization", "Authorization", "Proxy-Authorization", "cookie", "Set-Cookie", "x-api-key", "X-ApiKey",
        "x-csrf-token", "Private-Token", "X-Vault-Token", "CF-Access-Client-Secret", "Cf-Access-Jwt-Assertion",
        "X-Auth-Key", "X-Auth-Password", "X-Session-Id", "x-amz-credential"
    }) {
        EXPECT_EQ(HttpLogSecrets::headerForLog(name, "abc"), "***") << name;
    }
}

TEST(HttpLogSecrets, OtherHeadersStay)
{
    for (const char *name : {
        "host", ":authority", "user-agent", "x-forwarded-for", "referer", "content-type", "sec-websocket-key", "accept"
    }) {
        EXPECT_EQ(HttpLogSecrets::headerForLog(name, "abc"), "abc") << name;
    }
}

TEST(HttpLogSecrets, AddressesInHeaders)
{
    EXPECT_EQ(HttpLogSecrets::headerForLog("Referer", "https://a.b/c?token=x&d=1#e"), "https://a.b/c?token=***&d=1#e");
    EXPECT_EQ(HttpLogSecrets::headerForLog("referer", "https://a.b/c?auth=x#e"), "https://a.b/c?auth=***#e");
}

TEST(HttpLogSecrets, Query)
{
    EXPECT_EQ(HttpLogSecrets::queryForLog(""), "");
    EXPECT_EQ(HttpLogSecrets::queryForLog("a=1&b"), "a=1&b");
    EXPECT_EQ(HttpLogSecrets::queryForLog("auth=QmFz=&a=1&Access_Token=x"), "auth=***&a=1&Access_Token=***");
    EXPECT_EQ(HttpLogSecrets::queryForLog("author=me&tokens=3&page_token"), "author=me&tokens=3&page_token");
    EXPECT_EQ(HttpLogSecrets::queryForLog("password=&token"), "password=***&token");
}
