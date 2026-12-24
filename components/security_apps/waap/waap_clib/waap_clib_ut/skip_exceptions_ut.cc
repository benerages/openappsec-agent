#include "generic_rulebase/parameters_config.h"

#include <sstream>

#include "cptest.h"

using namespace std;
using namespace testing;

static ParameterException
loadException(const string &items, const string &action, const string &op = "and")
{
    stringstream ss(
        R"({"match": {"type": "operator", "op": ")" + op + R"(", "items": [)" + items +
        R"(]}, "behavior": {"id": "1", "key": "action", "value": ")" + action + R"("}})"
    );
    cereal::JSONInputArchive archive(ss);
    ParameterException exception;
    exception.load(archive);
    return exception;
}

static string
condition(const string &key, const string &value, const string &op = "equals")
{
    return R"({"type": "condition", "op": ")" + op + R"(", "key": ")" + key + R"(", "value": [")" + value + R"("]})";
}

static const string edit = condition("url", "/edit/.+") + "," + condition("paramName", "content");

TEST(SkipExceptions, MissingValuesCouldMatch)
{
    EXPECT_TRUE(loadException(edit, "ignore").couldIgnore({{"url", {"/edit/a"}}}));
    EXPECT_TRUE(loadException(edit, "ignore").couldIgnore({}));
}

TEST(SkipExceptions, KnownValuesDecide)
{
    EXPECT_FALSE(loadException(edit, "ignore").couldIgnore({{"url", {"/comments"}}}));
    EXPECT_FALSE(loadException(condition("url", "/a", "not-equals"), "ignore").couldIgnore({{"url", {"/a"}}}));
}

TEST(SkipExceptions, OneOfSeveralIsEnough)
{
    EXPECT_TRUE(loadException(edit, "ignore", "or").couldIgnore({{"url", {"/comments"}}}));
    EXPECT_FALSE(
        loadException(condition("url", "/a") + "," + condition("url", "/b"), "ignore", "or")
            .couldIgnore({{"url", {"/c"}}})
    );
}

TEST(SkipExceptions, OtherActionsDoNotSkip)
{
    EXPECT_FALSE(loadException(edit, "accept").couldIgnore({{"url", {"/edit/a"}}}));
    EXPECT_FALSE(loadException(edit, "reject").couldIgnore({{"url", {"/edit/a"}}}));
}

TEST(SkipExceptions, AnyOfAMergedListIsEnough)
{
    auto entry = [] (const string &match, const string &action) {
        return R"({"match": )" + match + R"(, "behavior": {"id": "1", "key": "action", "value": ")" + action + R"("}})";
    };
    stringstream ss(
        R"({"exceptions": [)" + entry(condition("url", "/a"), "accept") + "," +
        entry(condition("sourceIP", "10.0.0.0/8"), "ignore") + "]}"
    );
    cereal::JSONInputArchive archive(ss);
    ParameterException exception;
    exception.load(archive);

    EXPECT_TRUE(exception.couldIgnore({{"url", {"/b"}}, {"sourceIP", {"10.1.2.3"}}}));
    EXPECT_FALSE(exception.couldIgnore({{"url", {"/a"}}, {"sourceIP", {"192.0.2.1"}}}));
}
