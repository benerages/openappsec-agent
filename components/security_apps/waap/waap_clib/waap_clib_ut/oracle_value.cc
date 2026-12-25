// The mode "apply": the scan of one value.
//
// {"id":1,"value":"<b64>","stage":"url_param","binary":false,"split":null}
// {"id":1,"suspicious":true,"keywords":["<b64>"],"regexes":["<b64>"],"patterns":{"name":["<b64>"]},
//  "unescaped":"<b64>","regex_errors":0}
//
// "split" is null, "sem" or "pipe". The lists are sorted by bytes, equal items stay.
//
// The mode "function": one helper of the engine.
//
// {"id":1,"function":"unescape","value":"<b64>"}
// {"id":1,"result":"<b64>"}
//
// The result is a text in base64, a number, a flag, a list or an object. See the tables below for the names. More
// fields of the input:
//
// percent           plus
// unquote-plus      url, plus
// base64-test       offset (0)
// base64-chunk      clear, prefix
// broken-utf8-test  unquoted, base64
// cookie-value      key, base64
// split             separator, one character
// score             instead of "value": keywords, a list in base64, in the order of the agent (sorted by bytes),
//                   and pool
// stage2            instead of "value": events, a list of {"source","agent","uri","param","keywords","location",
//                   "score","repeat"}. Only "location" is plain text, the other texts are base64. "repeat" (1) is how
//                   often the event happens. The result has one entry for each event of the list, that of its last
//                   repetition. All events of a line share one state, the next line starts with a new one.

#include "oracle_case.h"

#include <functional>
#include <map>
#include <stdexcept>
#include <vector>

#include "../D2Main.h"
#include "../ParserBinaryFile.h"
#include "../WaapAssetState.h"
#include "../WaapSampleValue.h"
#include "../WaapScores.h"
#include "../WaapValueStatsAnalyzer.h"
#include "../Waf2Util.h"
#include "oracle_hooks.h"

using namespace std;

// These two are not in a header.
void fixBreakingSpace(string &line);
bool checkBinaryData(const string &line, bool binaryDataFound);

namespace Oracle {

class Apply : public Case
{
public:
    Apply(JsonObject &line, const Engine &engine)
            :
        state(engine.state),
        value(line.bytes("value")),
        stage(line.text("stage")),
        is_binary(line.flag("binary"))
    {
        if (!line.get("split").IsNull()) {
            const string type = line.text("split");
            if (type != "sem" && type != "pipe") throw runtime_error("unknown split");
            split = type;
        }
    }

    void
    run() override
    {
        result = Waf2ScanResult();
        uint64_t errors_before = regex_errors.scan;
        is_suspicious = state->apply(value, result, stage, is_binary, split);
        errors = regex_errors.scan - errors_before;
    }

    string
    answer() const override
    {
        string patterns;
        for (const auto &pattern : result.found_patterns) {
            if (!patterns.empty()) patterns += ',';
            patterns += jsonText(pattern.first) + ":" + jsonSortedBytesList(pattern.second);
        }
        return
            ",\"suspicious\":" + jsonFlag(is_suspicious) +
            ",\"keywords\":" + jsonSortedBytesList(result.keyword_matches) +
            ",\"regexes\":" + jsonSortedBytesList(result.regex_matches) +
            ",\"patterns\":{" + patterns + "}" +
            ",\"unescaped\":" + jsonBytes(result.unescaped_line) +
            ",\"regex_errors\":" + to_string(errors);
    }

private:
    shared_ptr<WaapAssetState> state;
    string value;
    string stage;
    bool is_binary;
    Maybe<string> split = genError("not splitted");
    Waf2ScanResult result;
    bool is_suspicious = false;
    uint64_t errors = 0;
};

unique_ptr<Case> readApply(JsonObject &line, const Engine &engine) { return unique_ptr<Case>(new Apply(line, engine)); }

// Returns the result as JSON.
using Function = std::function<string()>;

class FunctionCase : public Case
{
public:
    explicit FunctionCase(const Function &_function) : function(_function) {}
    void run() override { result = function(); }
    string answer() const override { return ",\"result\":" + result; }

private:
    Function function;
    string result;
};

static const map<string, string (*)(string)> bytes_functions = {
    {"unescape", [] (string s) { return unescape(s); }},
    {"invalid-utf8", [] (string s) { return Waap::Util::unescapeInvalidUtf8(s); }},
    {"broken-utf8", [] (string s) { return Waap::Util::unescapeBrokenUtf8(s); }},
    {"normalise-uri", [] (string s) { return normalize_uri(s); }},
    {"normalise-param", [] (string s) { return normalize_param(s); }},
    {"utf16", [] (string s) {
        ValueStatsAnalyzer stats(s);
        if (stats.isUTF16) Waap::Util::decodeUtf16Value(stats, s);
        return s;
    }},
    // the steps of "unescape"
    {"filter-unicode", [] (string s) { fixBreakingSpace(s); filterUnicode(s); return s; }},
    {"utf7", [] (string s) { return filterUTF7(s); }},
    {"html-entities", [] (string s) { s.erase(escape_html(s.begin(), s.end()), s.end()); return s; }},
    {"backslashes", [] (string s) { s.erase(escape_backslashes(s.begin(), s.end()), s.end()); return s; }},
    {"unescape-unicode", [] (string s) { unescapeUnicode(s); return s; }},
    {"trim-spaces", [] (string s) { trimSpaces(s); return s; }},
    // small helpers
    {"strip-spaces", [] (string s) { stripSpaces(s); return s; }},
    {"base64-align", [] (string s) { alignBase64Chunk(s); return s; }},
    {"base64-plain-encode", [] (string s) { return Waap::Util::base64Encode(s); }},
    {"base64-plain-decode", [] (string s) { return Waap::Util::base64Decode(s); }},
};

static const map<string, bool (*)(const string &)> flag_functions = {
    {"url-encoded", [] (const string &s) { return checkUrlEncoded(s.data(), s.size()); }},
    {"is-json", [] (const string &s) { return Waap::Util::isValidJson(s); }},
    {"screened-json", [] (const string &s) { return Waap::Util::isScreenedJson(s); }},
    // Text up to the first NUL, like the caller in the agent.
    {"html-tag", [] (const string &s) { return startsWithHtmlTagName(s.c_str()); }},
    {"is-gzipped", [] (const string &s) { return Waap::Util::isGzipped(s); }},
    {"binary-data", [] (const string &s) { return checkBinaryData(s, false); }},
    {"invalid-utf8-test", [] (const string &s) { return Waap::Util::containsInvalidUtf8(s); }},
    {"two-escapes", [] (const string &s) { return Waap::Util::containsPercentEncoding(s); }},
    {"csp-report-policy", [] (const string &s) { return Waap::Util::containsCspReportPolicy(s); }},
    {"nosql-key", [] (const string &s) { return Waap::Util::testNoSQLKeySuspect(s); }},
    {"bare-utf8", [] (const string &s) { return Waap::Util::testUrlBareUtf8Evasion(s); }},
    {"bad-utf8", [] (const string &s) { return Waap::Util::testUrlBadUtf8Evasion(s); }},
};

static const map<string, int (*)(const string &)> number_functions = {
    // where the JSON begins, or -1
    {"prefixed-json", [] (const string &s) { return Waap::Util::definePrefixedJson(s); }},
    // 0 unknown, 1 XML, 2 JSON, 3 GraphQL, 4 HTML, 5 multipart, 6 URL-encoded, 7 WBXML
    {"content-type", [] (const string &s) { return int(Waap::Util::detectContentType(s.c_str())); }},
    // 0 none, 1 PNG, 2 JPEG, 3 PDF
    {"file-header", [] (const string &s) { return int(ParserBinaryFile::detectBinaryFileHeader(s)); }},
    // 0 unknown, 1 sensor data
    {"known-source", [] (const string &s) { return int(Waap::Util::detectKnownSource(s)); }},
};

static string
base64Test(const string &value, size_t offset)
{
    string key, decoded;
    Waap::Util::BinaryFileType file = Waap::Util::FILE_TYPE_NONE;
    const char *variant = "";
    switch (Waap::Util::b64Test(value, key, decoded, file, offset)) {
        case SINGLE_B64_CHUNK_CONVERT: variant = "single"; break;
        case KEY_VALUE_B64_PAIR: variant = "key-value"; break;
        case CONTINUE_AS_IS: variant = "as-is"; break;
        case CONTINUE_DUAL_SCAN: variant = "dual"; break;
    }
    return
        "{\"variant\":" + jsonText(variant) + ",\"key\":" + jsonBytes(key) + ",\"value\":" + jsonBytes(decoded) +
        ",\"file\":" + to_string(int(file)) + "}";
}

static string
base64Chunk(const string &value, bool clear, bool prefix)
{
    string decoded;
    const char *status = "";
    switch (decodeBase64Chunk(value, value.begin(), value.end(), decoded, clear, prefix)) {
        case B64_DECODE_INVALID: status = "invalid"; break;
        case B64_DECODE_OK: status = "ok"; break;
        case B64_DECODE_INCOMPLETE: status = "incomplete"; break;
        case B64_DECODE_SUSPECTED: status = "suspected"; break;
    }
    return "{\"status\":" + jsonText(status) + ",\"text\":" + jsonBytes(decoded) + "}";
}

static string
base64Decode(const string &value)
{
    int decoded = 0, deleted = 0;
    string text;
    Waap::Util::b64Decode(value, b64DecodeChunk, decoded, deleted, text);
    return
        "{\"text\":" + jsonBytes(text) + ",\"decoded\":" + to_string(decoded) + ",\"deleted\":" +
        to_string(deleted) + "}";
}

static string
jsonParam(const string &text)
{
    string key, value;
    bool found = Waap::Util::detectJSONasParameter(text, key, value);
    return
        "{\"found\":" + jsonFlag(found) + ",\"key\":" + jsonBytes(key) + ",\"value\":" + jsonBytes(value) + "}";
}

static string
stats(const string &value)
{
    ValueStatsAnalyzer stats(value);
    return
        "{\"slash\":" + jsonFlag(stats.hasCharSlash) +
        ",\"colon\":" + jsonFlag(stats.hasCharColon) +
        ",\"ampersand\":" + jsonFlag(stats.hasCharAmpersand) +
        ",\"equal\":" + jsonFlag(stats.hasCharEqual) +
        ",\"two_equal\":" + jsonFlag(stats.hasTwoCharsEqual) +
        ",\"semicolon\":" + jsonFlag(stats.hasCharSemicolon) +
        ",\"pipe\":" + jsonFlag(stats.hasCharPipe) +
        ",\"zeros_even\":" + to_string(stats.longestZerosSeq[0]) +
        ",\"zeros_odd\":" + to_string(stats.longestZerosSeq[1]) +
        ",\"utf16\":" + jsonFlag(stats.isUTF16) +
        ",\"split_semicolon\":" + jsonFlag(stats.canSplitSemicolon) +
        ",\"split_pipe\":" + jsonFlag(stats.canSplitPipe) +
        ",\"space\":" + jsonFlag(stats.hasSpace) +
        ",\"url_encoded\":" + jsonFlag(stats.isUrlEncoded) +
        ",\"less\":" + jsonFlag(stats.hasCharLess) +
        ",\"double_quote\":" + jsonFlag(stats.hasDoubleQuote) +
        ",\"percent\":" + jsonFlag(stats.hasPercent) +
        ",\"textual\":" + jsonBytes(stats.textual) + "}";
}

// The matches of one list of patterns as pairs of name and text, at most five of each pattern.
static string
matchesOfList(const SampleValue &sample, const Regex &list)
{
    vector<RegexMatch> matches;
    sample.findMatches(list, matches);

    vector<pair<string, string>> found;
    for (const RegexMatch &match : matches) {
        // The first group is the whole match, it has no name.
        for (size_t i = 1; i < match.groups.size(); i++) {
            found.emplace_back(match.groups[i].name, match.groups[i].value);
        }
    }
    sort(found.begin(), found.end());
    return jsonList(found, [] (const pair<string, string> &match) {
        return "[" + jsonText(match.first) + "," + jsonBytes(match.second) + "]";
    });
}

// "active" has the words of the preconditions that decide which patterns run. The value is searched as it is.
static string
matches(const string &value, const Signatures &signatures)
{
    Waap::RegexPreconditions::PmWordSet words;
    signatures.m_regexPreconditions->pmScan(
        Buffer(value.data(), value.size(), Buffer::MemoryType::STATIC), words
    );
    vector<string> active;
    for (Waap::RegexPreconditions::WordIndex word : words) {
        active.push_back(signatures.m_regexPreconditions->getWordStrByWordIndex(word));
    }
    sort(active.begin(), active.end());

    SampleValue sample(value, &signatures);
    return
        "{\"active\":" + jsonList(active, jsonText) +
        ",\"specific\":" + matchesOfList(sample, signatures.specific_acuracy_keywords_regex) +
        ",\"words\":" + matchesOfList(sample, signatures.words_regex) +
        ",\"patterns\":" + matchesOfList(sample, signatures.pattern_regex) + "}";
}

// The same steps as in Scanner::getScoreFromPool, which needs a transaction.
static string
score(const vector<string> &keywords, const string &pool, const ScoreBuilder &builder)
{
    vector<double> parts, coefs;
    vector<string> pairs;
    KeywordsStats stats = builder.getSnapshotStats(pool);
    if (!keywords.empty()) {
        Waap::Scores::calcIndividualKeywords(builder, pool, keywords, parts, coefs);
        Waap::Scores::calcCombinations(builder, pool, keywords, parts, coefs, pairs);
    }
    double result = stats.isLinModel ?
        Waap::Scores::calcLogisticRegressionScore(coefs, stats.linModelIntercept, stats.linModelNNZCoef) :
        Waap::Scores::calcArrayScore(parts);
    return
        "{\"score\":" + jsonNumber(result) + ",\"parts\":" + jsonList(parts, jsonNumber) +
        ",\"coefs\":" + jsonList(coefs, jsonNumber) + ",\"pairs\":" + jsonBytesList(pairs) + "}";
}

struct Event
{
    D2InputData input;
    uint64_t repeat;
};

static vector<Event>
readEvents(JsonObject &line)
{
    const rapidjson::Value &list = line.get("events");
    if (!list.IsArray()) throw runtime_error("\"events\" has the wrong type");
    vector<Event> events;
    for (auto item = list.Begin(); item != list.End(); ++item) {
        JsonObject fields(*item);
        Event event;
        event.input.sourceIdentifier = fields.bytes("source");
        event.input.userAgent = fields.bytes("agent");
        event.input.uri = fields.bytes("uri");
        event.input.param = fields.bytes("param");
        event.input.location = fields.text("location");
        event.input.keywordMatches = fields.bytesList("keywords");
        event.input.score = fields.real("score");
        event.repeat = fields.has("repeat") ? fields.number("repeat") : 1;
        if (event.repeat == 0) throw runtime_error("\"repeat\" is 0");
        fields.finish();
        events.push_back(event);
    }
    return events;
}

static string
stage2(const vector<Event> &events)
{
    D2Main state("");
    return jsonList(events, [&state] (const Event &event) {
        D2OutputData output;
        for (uint64_t i = 0; i < event.repeat; i++) {
            output = state.analyzeData(event.input);
        }
        return
            "{\"final\":" + jsonNumber(output.finalScore) +
            ",\"reputation\":" + jsonNumber(output.relativeReputation) +
            ",\"absolute\":" + jsonNumber(output.absoluteReputation) +
            ",\"fp_factor\":" + jsonNumber(output.fpMitigationScore) +
            ",\"class\":" + to_string(int(output.fpClassification)) +
            ",\"mean\":" + jsonNumber(output.reputationMean) +
            ",\"variance\":" + jsonNumber(output.variance) + "}";
    });
}

static Function
readFunctionOfValue(const string &name, const string &value, JsonObject &line, const Engine &engine)
{
    auto bytes_function = bytes_functions.find(name);
    if (bytes_function != bytes_functions.end()) {
        auto call = bytes_function->second;
        return [=] () { return jsonBytes(call(value)); };
    }
    auto flag_function = flag_functions.find(name);
    if (flag_function != flag_functions.end()) {
        auto call = flag_function->second;
        return [=] () { return jsonFlag(call(value)); };
    }
    auto number_function = number_functions.find(name);
    if (number_function != number_functions.end()) {
        auto call = number_function->second;
        return [=] () { return to_string(call(value)); };
    }

    shared_ptr<WaapAssetState> state = engine.state;
    shared_ptr<Signatures> signatures = engine.signatures;
    if (name == "base64-decode") return [=] () { return base64Decode(value); };
    if (name == "json-param") return [=] () { return jsonParam(value); };
    if (name == "stats") return [=] () { return stats(value); };
    if (name == "matches") return [=] () { return matches(value, *signatures); };
    if (name == "sample-type") return [=] () { return jsonList(state->getSampleType(value), jsonText); };
    if (name == "is-binary") return [=] () { return jsonFlag(state->isBinarySampleType(value)); };
    if (name == "is-wbxml") return [=] () { return jsonFlag(state->isWBXMLSampleType(value)); };
    if (name == "percent") {
        bool plus = line.flag("plus");
        return [=] () {
            string text = value;
            Waap::Util::decodePercentEncoding(text, plus);
            return jsonBytes(text);
        };
    }
    if (name == "unquote-plus") {
        bool url = line.flag("url"), plus = line.flag("plus");
        return [=] () {
            string text = value;
            text.erase(unquote_plus(text.begin(), text.end(), url, plus), text.end());
            return jsonBytes(text);
        };
    }
    if (name == "base64-test") {
        uint64_t offset = line.has("offset") ? line.number("offset") : 0;
        if (offset > value.size()) throw runtime_error("\"offset\" is behind the end of the value");
        return [=] () { return base64Test(value, offset); };
    }
    if (name == "base64-chunk") {
        bool clear = line.flag("clear"), prefix = line.flag("prefix");
        return [=] () { return base64Chunk(value, clear, prefix); };
    }
    if (name == "broken-utf8-test") {
        const string unquoted = line.bytes("unquoted");
        return [=] () { return jsonFlag(Waap::Util::containsBrokenUtf8(value, unquoted).ok()); };
    }
    if (name == "cookie-value") {
        const string key = line.bytes("key");
        return [=] () { return jsonBytes(Waap::Util::extractKeyValueFromCookie(value, key)); };
    }
    if (name == "split") {
        const string separator = line.text("separator");
        if (separator.size() != 1) throw runtime_error("a separator is one byte");
        return [=] () { return jsonBytesList(split(value, separator[0])); };
    }
    throw runtime_error("unknown function");
}

unique_ptr<Case>
readFunction(JsonObject &line, const Engine &engine)
{
    const string name = line.text("function");
    Function function;
    if (name == "score") {
        const vector<string> keywords = line.bytesList("keywords");
        const string pool = line.text("pool");
        shared_ptr<WaapAssetState> state = engine.state;
        function = [=] () { return score(keywords, pool, state->scoreBuilder); };
    } else if (name == "stage2") {
        const vector<Event> events = readEvents(line);
        function = [=] () { return stage2(events); };
    } else {
        function = readFunctionOfValue(name, line.bytes("value"), line, engine);
    }
    return unique_ptr<Case>(new FunctionCase(function));
}

} // namespace Oracle
