#include "http_log_secrets.h"

#include <chrono>
#include <string>

#include "cptest.h"

using namespace std;
using namespace testing;

TEST(HttpLogSecrets, HeadersWithCredentials)
{
    for (const char *name : {
        "authorization", "Authorization", "Proxy-Authorization", "cookie", "Set-Cookie", "x-api-key", "X-ApiKey",
        "x-csrf-token", "Private-Token", "X-Vault-Token", "CF-Access-Client-Secret", "Cf-Access-Jwt-Assertion",
        "X-Auth-Key", "X-Auth-Password", "X-Session-Id", "x-amz-credential",
        "X-Auth", "X-API_Key", "X-Authentication", "X-CSRF", "X-XSRF", "Ocp-Apim-Subscription-Key", "x-functions-key",
        "X-Access-Key"
    }) {
        EXPECT_EQ(HttpLogSecrets::headerForLog(name, "abc"), "***") << name;
    }
}

TEST(HttpLogSecrets, OtherHeadersStay)
{
    for (const char *name : {
        "host", ":authority", "x-author", "foo-x-auth", "user-agent", "x-forwarded-for", "referer", "content-type", "sec-websocket-key",
        "accept"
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

TEST(HttpLogSecrets, NamesOfParameters)
{
    for (const char *name : {
        "%61uth", "access%5ftoken", "access-token", "token[]", "auth[0]", "user[password]", "user%5Bpassword%5D",
        "user.password", "jsessionid", "PHPSESSID", "sid", "csrf_token", "csrfmiddlewaretoken", "X-Amz-Signature", "sig",
        "X-Amz-Security-Token", "client-secret", "x-api-key", "pwd", "a%2bauth", "auth%2b1", "_csrf", "XSRF",
        "password_confirmation", "password1", "secretKey", "secret_key", "access-key", "client_assertion"
    }) {
        EXPECT_EQ(HttpLogSecrets::queryForLog(string(name) + "=abc&b=1"), string(name) + "=***&b=1") << name;
    }
    for (const char *name : {"author", "tokens", "sidebar", "design", "session_count", "%", "%4", "%zz", "[", "a[b"}) {
        EXPECT_EQ(HttpLogSecrets::queryForLog(string(name) + "=abc"), string(name) + "=abc") << name;
    }
}

TEST(HttpLogSecrets, OtherSeparators)
{
    EXPECT_EQ(HttpLogSecrets::queryForLog("page=1;auth=x&b=2"), "page=1;auth=***&b=2");
    EXPECT_EQ(HttpLogSecrets::queryForLog("v=1?auth=x"), "v=1?auth=***");
    // these characters may be part of the value
    EXPECT_EQ(HttpLogSecrets::queryForLog("auth=x;y?z&b=2"), "auth=***&b=2");
    EXPECT_EQ(HttpLogSecrets::queryForLog("a=1;b=2?c&&;d"), "a=1;b=2?c&&;d");
}

TEST(HttpLogSecrets, Urls)
{
    EXPECT_EQ(HttpLogSecrets::urlForLog("/a/token=b"), "/a/token=b");
    EXPECT_EQ(HttpLogSecrets::urlForLog("/a;b?auth=x"), "/a;b?auth=***");
    EXPECT_EQ(HttpLogSecrets::urlForLog("/a;jsessionid=x?b=1&c=2"), "/a;jsessionid=***&c=2");
    EXPECT_EQ(HttpLogSecrets::urlForLog("/a?b=1#access_token=x&c=2"), "/a?b=1#access_token=***&c=2");
    EXPECT_EQ(HttpLogSecrets::urlForLog("https://me:x@y@a.b/c@d"), "https://***@a.b/c@d");
    EXPECT_EQ(HttpLogSecrets::queryForLog("next=https://me:x@a.b/c&d=1"), "next=https://***@a.b/c&d=1");
    EXPECT_EQ(HttpLogSecrets::headerForLog("referer", "https://me:x@a.b/c"), "https://***@a.b/c");
    EXPECT_EQ(HttpLogSecrets::urlForLog("https://a.b/c@d ://"), "https://a.b/c@d ://");
    EXPECT_EQ(HttpLogSecrets::urlForLog("/a#access_token=x&b=1"), "/a#access_token=***&b=1");
    EXPECT_EQ(HttpLogSecrets::urlForLog("http://a://me:x@b/c"), "http://a://***@b/c");
    EXPECT_EQ(HttpLogSecrets::urlForLog("https://me:x&y;z@a.b/c"), "https://***@a.b/c");
    EXPECT_EQ(
        HttpLogSecrets::queryForLog("a=http://a.b&next=https://me:x@c.d/e"),
        "a=http://a.b&next=https://***@c.d/e"
    );
    EXPECT_EQ(HttpLogSecrets::queryForLog("a=http://a.b&email=me@c.d"), "a=http://a.b&email=me@c.d");
    EXPECT_EQ(HttpLogSecrets::urlForLog("/a?a=http://a.b&email=me@c.d"), "/a?a=http://a.b&email=me@c.d");
}

TEST(HttpLogSecrets, Messages)
{
    EXPECT_EQ(
        HttpLogSecrets::messageForLog(
            "limiting requests, request: \"GET /a?auth=x HTTP/1.1\", referrer: \"https://a.b/?sid=x\""
        ),
        "limiting requests, request: \"GET /a?auth=*** HTTP/1.1\", referrer: \"https://a.b/?sid=***\""
    );
    EXPECT_EQ(
        HttpLogSecrets::messageForLog(
            "a, request: \"GET /a?b=1&sid=x\"y z HTTP/1.1\", upstream: \"http://a.b/?sid=x\"y&c=1\""
        ),
        "a, request: \"GET /a?b=1&sid=*** HTTP/1.1\", upstream: \"http://a.b/?sid=***&c=1\""
    );
    EXPECT_EQ(HttpLogSecrets::messageForLog("open() \"/a b\" failed (2: x)"), "open() \"/a b\" failed (2: x)");
    EXPECT_EQ(HttpLogSecrets::messageForLog("request: \"GET /a?sid=x y"), "request: \"GET /a?sid=***");
    EXPECT_EQ(HttpLogSecrets::messageForLog("to https://a.b/?sid=x now"), "to https://a.b/?sid=*** now");
    EXPECT_EQ(HttpLogSecrets::messageForLog(" a  \"b\" "), " a  \"b\" ");
}

TEST(HttpLogSecrets, LongInputTakesLinearTime)
{
    for (const char *piece : {"&", ";", "?", "://", "://a@", "a=", "%", "[", "\"", "\" "}) {
        string text;
        while (text.size() < 4000000) text += piece;
        const auto start = chrono::steady_clock::now();
        HttpLogSecrets::queryForLog(text);
        HttpLogSecrets::messageForLog(text);
        EXPECT_LT(chrono::steady_clock::now() - start, chrono::seconds(10)) << piece;
    }
}
