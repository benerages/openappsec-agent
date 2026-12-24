#include "../Waf2Util.h"

#include "cptest.h"

using namespace std;
using namespace testing;

TEST(NormalizeUri, KeepsWords)
{
    EXPECT_EQ(normalize_uri("/api/containers/logs"), "/api/containers/logs");
    EXPECT_EQ(normalize_uri("/"), "/");
    EXPECT_EQ(normalize_uri("/api//logs/"), "/api//logs/");
}

TEST(NormalizeUri, ReplacesNumbersAndDropsTheQuery)
{
    EXPECT_EQ(normalize_uri("/users/42/posts/7?page=3"), "/users/_num/posts/_num");
}

TEST(NormalizeUri, ReplacesHexIds)
{
    EXPECT_EQ(
        normalize_uri("/api/containers/f91cf04b235a7bdd5b350a24855db8e3f91cf04b235a7bdd5b350a24855db8e3/logs"),
        "/api/containers/_num/logs"
    );
    EXPECT_EQ(normalize_uri("/commit/9F1cE07"), "/commit/_num");
    EXPECT_EQ(normalize_uri("/commit/9f1ce0?w=1"), "/commit/_num");
}

TEST(NormalizeUri, ReplacesUuids)
{
    EXPECT_EQ(
        normalize_uri("/api/v2.1/repos/7d2f0c1a-3b4e-4f5a-9c8d-0123456789ab/dir/"),
        "/api/v2.1/repos/_num/dir/"
    );
}

TEST(NormalizeUri, KeepsWordsThatLookLikeHex)
{
    EXPECT_EQ(normalize_uri("/facade/decade"), "/facade/decade");
    EXPECT_EQ(normalize_uri("/a1b2c"), "/a1b2c");
    EXPECT_EQ(normalize_uri("/-/dead-beef"), "/-/dead-beef");
    EXPECT_EQ(normalize_uri("/v1.2.345678"), "/v1.2.345678");
    EXPECT_EQ(normalize_uri("/id-9f1ce07b"), "/id-9f1ce07b");
}

TEST(NormalizeUri, IsStableWhenRepeated)
{
    string once = normalize_uri("/api/containers/f91cf04b235a/logs/12");
    EXPECT_EQ(normalize_uri(once), once);
}
