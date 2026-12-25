// The mode "request": a whole request, up to the decision.
//
// {"id":1,"method":"<b64>","uri":"<b64>","headers":[["<b64 name>","<b64 value>"]],"chunks":["<b64>"],
//  "source":"192.0.2.1","source_identifier":"192.0.2.1"}
//
// "chunks" has the parts of the body, none of them is empty. Without a part the request has no body. The last two
// fields are optional: the address of the client (192.0.2.1), and the value that the agent found for the source.
//
// {"id":1,
//  "values":[{"stage":"head","rescan":false,"kind":"scanned","location":"url_param","name":"<b64>","depth":0,
//    "binary":false,"split":null,"flags":null,"value":"<b64>","skipped":false,
//    "scans":[{"of":"value","input":"<b64>","suspicious":true,"keywords":["<b64>"],"regexes":["<b64>"],
//      "patterns":{"name":["<b64>"]},"unescaped":"<b64>",
//      "scored":{"keywords":["<b64>"],"filtered":[],"after_filter":["<b64>"],"pairs":["<b64>"],"parts":[1.5],
//        "coefs":[1.5],"score":5,"score_unfiltered":5,"ignored":false,"reported":true,"accepted":true}}]}],
//  "best":{"head":{"location":"url_param","param":"<b64>","sample":"<b64>","score":5,"keywords":["<b64>"],
//    "filtered":[],"after_filter":["<b64>"],"pairs":["<b64>"],"parts":[1.5],"attack_types":["SQL Injection"],
//    "origin":0},"body":null},
//  "stage2":{"head":{"threat":3,"final":4.5,"reputation":5.1,"fp_factor":10,"mean":40.0,"variance":4.0},"end":null},
//  "limits":{"head":"inspect","body":"inspect","which":null},
//  "verdict":{"critical":"pass","high":"block","medium":"block"},
//  "blocked_at":{"critical":null,"high":"head","medium":"head"},
//  "notes":["<b64>"],"regex_errors":0,"error":null}
//
// values      each value that reaches the scanner, in this order. "stage" is "head" (URI and headers) or "body".
//             "rescan" marks the parts of a path that are scanned again. "kind" is
//               scanned         a scan of the value, sometimes before it one of the name
//               cookie-skipped  not scanned because of the name of the cookie
//               fixed           a finding without a scan. "scans" then has this finding
//             "skipped" means that an exception leaves out this parameter. "flags" is always null: the scanner does not
//             pass them on, see the mode "decoder"
// scans       "keywords" and so on are the result of the scan. In "scored" they are what the score was made of: after
//             the scan of a value also those of the name. "scored" is null if the scan found nothing. "ignored" means
//             by an exception, or by the rule for CSP reports. "accepted" is null if the finding was not reported,
//             and otherwise whether it is now the best one
// best        the best finding after the headers and after the body. "origin" is its index in "values", or "jwt" for a
//             token without a signature
// stage2      after the headers and at the end. null if this stage was not reached, or if an exception accepts the
//             request
// limits      "inspect", "drop" or "accept"; null if the request ended before. "which" names the limit
// verdict     "pass" or "block" for each "minimum-confidence". One run gives all three, the thresholds for "threat" are
//             4, 3 and 2. The run goes on until "critical" blocks, so "values" can have more than another level needs.
//             In a sequence there is only the level of the policy
// blocked_at  "head", "body" (a limit during the body), "end" or null
//
// If the method or the URI has a NUL, the engine sees only the part before it. The answer then also has
// "cut_at_nul":true and is not made for a comparison.
//
// Lists are sorted by bytes and equal items stay, except "pairs", "parts" and "coefs" that keep their order.
//
// With --detail short an answer has only id, best (location, param, score, keywords), stage2, verdict, blocked_at,
// regex_errors, error, the number of values as "values", and "values_hash". This is the SHA-256 of the list "values"
// as it is printed above, but without "flags", "parts", "coefs", "score" and "score_unfiltered".

#include "oracle_case.h"

#include <arpa/inet.h>

#include <map>
#include <set>
#include <stdexcept>
#include <vector>

#include "../DeepAnalyzer.h"
#include "../WaapAssetState.h"
#include "../WaapDecision.h"
#include "../Waf2Util.h"
#include "context.h"
#include "oracle_hooks.h"
#include "oracle_state.h"

using namespace std;

namespace Oracle {

static string jsonOrNull(const string &json) { return json.empty() ? "null" : json; }

struct Scan
{
    bool is_name = false;
    string input;
    bool is_suspicious = false;
    Waf2ScanResult raw;

    int ignore_checks = 0;
    bool is_ignored = false;
    Waf2ScanResult scored;
    bool is_reported = false;
    bool is_accepted = false;

    // The rule for CSP reports has no call of its own.
    bool isIgnored() const { return is_ignored || (scored.score > 0 && !is_reported); }

    string
    print(bool for_hash) const
    {
        string result =
            string("{\"of\":\"") + (is_name ? "name" : "value") +
            "\",\"input\":" + jsonBytes(input) +
            ",\"suspicious\":" + jsonFlag(is_suspicious) +
            ",\"keywords\":" + jsonSortedBytesList(raw.keyword_matches) +
            ",\"regexes\":" + jsonSortedBytesList(raw.regex_matches) +
            ",\"patterns\":" + jsonPatterns(raw.found_patterns) +
            ",\"unescaped\":" + jsonBytes(raw.unescaped_line) + ",\"scored\":";
        if (!is_suspicious) return result + "null}";
        result +=
            "{\"keywords\":" + jsonSortedBytesList(scored.keyword_matches) +
            ",\"filtered\":" + jsonSortedBytesList(scored.filtered_keywords) +
            ",\"after_filter\":" + jsonSortedBytesList(scored.keywordsAfterFilter) +
            ",\"pairs\":" + jsonBytesList(scored.keywordCombinations);
        if (!for_hash) {
            result +=
                ",\"parts\":" + jsonList(scored.scoreArray, jsonNumber) +
                ",\"coefs\":" + jsonList(scored.coefArray, jsonNumber) +
                ",\"score\":" + jsonNumber(scored.score) +
                ",\"score_unfiltered\":" + jsonNumber(scored.scoreNoFilter);
        }
        return
            result + ",\"ignored\":" + jsonFlag(isIgnored()) + ",\"reported\":" + jsonFlag(is_reported) +
            ",\"accepted\":" + (is_reported ? jsonFlag(is_accepted) : "null") + "}}";
    }
};

struct Value
{
    bool is_body = false;
    bool is_rescan = false;
    string location;
    string name;
    size_t depth = 0;
    bool is_binary = false;
    string split; // empty if the value is not a part of a list
    string value;
    bool has_skip_check = false;
    bool is_skipped = false;
    bool is_fixed = false;
    vector<Scan> scans;

    string
    print(bool for_hash) const
    {
        const char *kind = is_fixed ? "fixed" : scans.empty() ? "cookie-skipped" : "scanned";
        return
            string("{\"stage\":\"") + (is_body ? "body" : "head") +
            "\",\"rescan\":" + jsonFlag(is_rescan) +
            ",\"kind\":" + jsonText(kind) +
            ",\"location\":" + jsonText(location) +
            ",\"name\":" + jsonBytes(name) +
            ",\"depth\":" + to_string(depth) +
            ",\"binary\":" + jsonFlag(is_binary) +
            ",\"split\":" + (split.empty() ? "null" : jsonText(split)) +
            (for_hash ? "" : ",\"flags\":null") +
            ",\"value\":" + jsonBytes(value) +
            // Without a scan the next check is that of another value.
            ",\"skipped\":" + jsonFlag(is_skipped && !scans.empty()) +
            ",\"scans\":" + jsonList(scans, [for_hash] (const Scan &scan) { return scan.print(for_hash); }) + "}";
    }
};

// Makes one record of each value from the calls that follow its onValue().
class ValueRecorder : public Recorder
{
public:
    explicit ValueRecorder(RecordingTransaction &_transaction) : transaction(_transaction) {}

    void
    onValue(const string &text) override
    {
        DeepParser &parser = transaction.getDeepParser();
        Value value;
        value.is_body = is_body;
        value.is_rescan = transaction.get_ignoreScore();
        value.location = parser.m_key.first();
        value.name = parser.m_key.str();
        value.depth = parser.depth();
        value.is_binary = parser.isBinaryData();
        const Maybe<string> split = parser.getSplitType();
        if (split.ok()) value.split = split.unpack();
        value.value = text;
        values.push_back(value);
    }

    void
    onScan(const string &input, const string &, bool is_suspicious, const Waf2ScanResult &res) override
    {
        Scan scan;
        scan.input = input;
        scan.is_suspicious = is_suspicious;
        scan.raw = res;
        vector<Scan> &scans = current().scans;
        // The scan of the value is always the last one.
        if (!scans.empty()) scans.back().is_name = true;
        scans.push_back(scan);
    }

    void
    onSkipCheck(const Waf2ScanResult &, bool is_skipped) override
    {
        // The parser asks before it opens a value, even before the first one. Only the first question after a value
        // is that of the scanner.
        if (values.empty() || current().has_skip_check) return;
        current().has_skip_check = true;
        current().is_skipped = is_skipped;
    }

    void
    onIgnoreCheck(const Waf2ScanResult &res, bool is_ignored) override
    {
        // Before a fixed finding there is no scan.
        if (current().scans.empty()) return;
        Scan &scan = current().scans.back();
        if (scan.ignore_checks++ == 0) {
            scan.is_ignored = is_ignored;
        } else {
            scan.scored = res;
        }
    }

    void
    onReport(const Waf2ScanResult &res, bool is_accepted) override
    {
        Value &value = current();
        if (value.scans.empty()) {
            Scan scan;
            scan.input = value.value;
            scan.is_suspicious = true;
            scan.raw = res;
            scan.scored = res;
            value.scans.push_back(scan);
            value.is_fixed = true;
        }
        value.scans.back().is_reported = true;
        value.scans.back().is_accepted = is_accepted;
    }

    // The value and the scan of the best finding, or null for the one that the engine takes from a token.
    const Scan *
    findBest(size_t &index) const
    {
        for (index = values.size(); index-- > 0;) {
            const vector<Scan> &scans = values[index].scans;
            for (auto scan = scans.rbegin(); scan != scans.rend(); ++scan) {
                const Waf2ScanResult &result = scan->scored;
                if (
                    scan->is_accepted && result.score == transaction.getScore() &&
                    result.location == transaction.getLocation() && result.param_name == transaction.getParam() &&
                    result.unescaped_line == transaction.getSample() &&
                    result.keyword_matches == transaction.getKeywordMatches()
                ) {
                    return &*scan;
                }
            }
        }
        return nullptr;
    }

    bool is_body = false;
    vector<Value> values;

private:
    Value &
    current()
    {
        if (values.empty()) throw logic_error("a scan without a value");
        return values.back();
    }

    RecordingTransaction &transaction;
};

// The best finding after one stage.
struct Best
{
    bool is_there = false;
    Waf2ScanResult result;
    set<string> attack_types;
    string origin;

    string
    print(bool is_short) const
    {
        if (!is_there) return "null";
        string text =
            "{\"location\":" + jsonText(result.location) + ",\"param\":" + jsonBytes(result.param_name) +
            (is_short ? "" : ",\"sample\":" + jsonBytes(result.unescaped_line)) +
            ",\"score\":" + jsonNumber(result.score) +
            ",\"keywords\":" + jsonSortedBytesList(result.keyword_matches);
        if (!is_short) {
            text +=
                ",\"filtered\":" + jsonSortedBytesList(result.filtered_keywords) +
                ",\"after_filter\":" + jsonSortedBytesList(result.keywordsAfterFilter) +
                ",\"pairs\":" + jsonBytesList(result.keywordCombinations) +
                ",\"parts\":" + jsonList(result.scoreArray, jsonNumber) +
                ",\"attack_types\":" + jsonList(attack_types, jsonText) +
                ",\"origin\":" + origin;
        }
        return text + "}";
    }
};

static bool
has(const vector<string> &list, const string &item)
{
    return find(list.begin(), list.end(), item) != list.end();
}

// The same as buildAttackTypes(), which can be called only once for a request: it collects the patterns.
static set<string>
attackTypes(const Waf2ScanResult &result, const Signatures &signatures, bool is_token)
{
    set<string> types;
    for (const auto &pattern : result.found_patterns) {
        auto found = signatures.m_attack_types.find(pattern.first);
        if (found == signatures.m_attack_types.end()) {
            types.insert("General");
        } else {
            types.insert(found->second.begin(), found->second.end());
        }
    }
    if (has(result.keyword_matches, "xml_entity")) types.insert("XML External Entity");
    if (has(result.keyword_matches, "url_instead_of_file")) types.insert("URL instead of file");
    if (is_token) types.insert("JWT");
    if (types.size() > 1) types.erase("General");
    return types;
}

class Request : public Case
{
public:
    Request(JsonObject &line, const Engine &engine)
            :
        states(engine.states),
        signatures(engine.signatures),
        options(engine.request),
        method(line.bytes("method")),
        uri(line.bytes("uri")),
        chunks(line.bytesList("chunks"))
    {
        const rapidjson::Value &list = line.get("headers");
        if (!list.IsArray()) throw runtime_error("\"headers\" has the wrong type");
        for (auto item = list.Begin(); item != list.End(); ++item) {
            if (!item->IsArray() || item->Size() != 2 || !(*item)[0].IsString() || !(*item)[1].IsString()) {
                throw runtime_error("a header is a list of name and value");
            }
            auto text = [&] (int i) { return string((*item)[i].GetString(), (*item)[i].GetStringLength()); };
            headers.emplace_back(decodeBase64(text(0)), decodeBase64(text(1)));
        }
        for (const string &chunk : chunks) {
            if (chunk.empty()) throw runtime_error("a chunk is empty");
        }
        if (line.has("source")) source = line.text("source");
        unsigned char address[sizeof(in6_addr)];
        if (inet_pton(AF_INET, source.c_str(), address) != 1 && inet_pton(AF_INET6, source.c_str(), address) != 1) {
            throw runtime_error("\"source\" is not an address");
        }
        if (line.has("source_identifier")) {
            source_identifier = line.text("source_identifier");
            if (source_identifier.empty()) throw runtime_error("\"source_identifier\" is empty");
        }
    }

    void prepare() override { states->prepare(); }

    void
    run() override
    {
        clear();
        ScopedContext context;
        if (!source_identifier.empty()) context.registerValue<string>("sourceIdentifiers", source_identifier);

        // A new object each time: start() does not set back everything.
        RecordingTransaction transaction(states->current());
        ValueRecorder recorder(transaction);
        struct Recording
        {
            explicit Recording(Recorder *recorder) { setRecorder(recorder); }
            ~Recording() { setRecorder(nullptr); }
        } recording(options.is_recorded ? &recorder : nullptr);

        const uint64_t errors_before = regex_errors.scan;
        process(transaction, recorder);
        states->used(transaction.getKeywordMatches().size() + transaction.getKeywordsCombinations().size());

        errors = regex_errors.scan - errors_before;
        for (const string &note : transaction.getNotes()) notes.push_back(note);
        values = move(recorder.values);
    }

    string
    answer() const override
    {
        string result = options.is_short ? "" : ",\"values\":" + printValues(false);
        result +=
            ",\"best\":{\"head\":" + best_head.print(options.is_short) + ",\"body\":" +
            best_body.print(options.is_short) + "}" +
            ",\"stage2\":{\"head\":" + jsonOrNull(stage2_head) + ",\"end\":" + jsonOrNull(stage2_end) + "}";
        if (!options.is_short) {
            result +=
                ",\"limits\":{\"head\":" + jsonOrNull(limit_head) + ",\"body\":" + jsonOrNull(limit_body) +
                ",\"which\":" + jsonOrNull(limit_name) + "}";
        }
        string verdicts, places;
        for (const auto &level : blocked_at) {
            const string start = (verdicts.empty() ? "" : ",") + jsonText(level.first) + ":";
            verdicts += start + (level.second.empty() ? "\"pass\"" : "\"block\"");
            places += start + (level.second.empty() ? "null" : jsonText(level.second));
        }
        result += ",\"verdict\":{" + verdicts + "},\"blocked_at\":{" + places + "}";
        if (options.is_short) {
            result +=
                ",\"values\":" + to_string(values.size()) + ",\"values_hash\":" + jsonText(sha256(printValues(true)));
        } else {
            result += ",\"notes\":" + jsonBytesList(notes);
        }
        result += ",\"regex_errors\":" + to_string(errors) + ",\"error\":null";
        if (method.find('\0') != string::npos || uri.find('\0') != string::npos) result += ",\"cut_at_nul\":true";
        return result;
    }

private:
    using Decision = shared_ptr<AutonomousSecurityDecision>;

    void
    clear()
    {
        values.clear();
        notes.clear();
        best_head = best_body = Best();
        stage2_head.clear();
        stage2_end.clear();
        limit_head.clear();
        limit_body.clear();
        limit_name.clear();
        blocked_at.clear();
        if (options.is_sequence) {
            blocked_at.emplace_back(options.level, "");
        } else {
            for (const char *level : {"critical", "high", "medium"}) blocked_at.emplace_back(level, "");
        }
    }

    // The same calls in the same order as in WaapComponent.
    void
    process(RecordingTransaction &transaction, ValueRecorder &recorder)
    {
        transaction.setIndex(1);
        transaction.start();
        transaction.set_transaction_remote(source.c_str(), 1234);
        transaction.set_transaction_local("192.0.2.2", 80);
        transaction.set_method(method.c_str());
        transaction.set_uri(uri.c_str());
        transaction.start_request_hdrs();
        for (const auto &header : headers) {
            transaction.add_request_hdr(
                header.first.data(), header.first.size(), header.second.data(), header.second.size()
            );
        }
        transaction.end_request_hdrs();
        readBest(transaction, recorder, best_head);
        if (!checkLimit(transaction, limit_head, "head")) return finish(transaction, best_head);

        const Decision decision = dynamic_pointer_cast<AutonomousSecurityDecision>(
            transaction.getWaapDecision().getDecision(AUTONOMOUS_SECURITY_DECISION)
        );
        bool is_blocked = transaction.decideAfterHeaders();
        readDecision(*decision, is_blocked, stage2_head, "head");
        if (is_blocked) return finish(transaction, best_head);

        recorder.is_body = true;
        if (!chunks.empty()) transaction.start_request_body();
        for (const string &chunk : chunks) {
            transaction.add_request_body_chunk(chunk.data(), chunk.size());
            if (!checkLimit(transaction, limit_body, "body")) {
                readBest(transaction, recorder, best_body);
                return finish(transaction, best_body);
            }
        }
        if (!chunks.empty()) transaction.end_request_body();
        transaction.end_request();
        readBest(transaction, recorder, best_body);

        AnalysisResult result;
        is_blocked = transaction.decideFinal(1, result) != 0;
        // Here a limit does not end the scan any more: the engine only blocks.
        const bool is_limit = !checkLimit(transaction, limit_body, "");
        readDecision(*decision, is_blocked, stage2_end, "end");
        if (is_limit && is_blocked) blockAll("end");
        finish(transaction, best_body);
    }

    // False if the request ends here.
    bool
    checkLimit(RecordingTransaction &transaction, string &limit, const string &stage)
    {
        const ServiceVerdict verdict = transaction.getUserLimitVerdict();
        if (verdict == ServiceVerdict::TRAFFIC_VERDICT_INSPECT) {
            limit = "\"inspect\"";
            return true;
        }
        const bool is_drop = verdict == ServiceVerdict::TRAFFIC_VERDICT_DROP;
        limit = is_drop ? "\"drop\"" : "\"accept\"";
        limit_name = jsonText(transaction.getViolatedUserLimitTypeStr());
        if (is_drop && !stage.empty()) blockAll(stage);
        return false;
    }

    void
    blockAll(const string &stage)
    {
        for (auto &level : blocked_at) {
            if (level.second.empty()) level.second = stage;
        }
    }

    void
    readDecision(const AutonomousSecurityDecision &decision, bool is_blocked, string &stage2, const string &stage)
    {
        // An exception that accepts the request leaves out the second stage.
        if (decision.shouldForceAllow()) return;
        const int threat = decision.getThreatLevel();
        stage2 =
            "{\"threat\":" + to_string(threat) +
            ",\"final\":" + jsonNumber(decision.getFinalScore()) +
            ",\"reputation\":" + jsonNumber(decision.getRelativeReputation()) +
            ",\"fp_factor\":" + jsonNumber(decision.getFpMitigationScore()) +
            ",\"mean\":" + jsonNumber(decision.getRelativeReputationMean()) +
            ",\"variance\":" + jsonNumber(decision.getVariance()) + "}";
        if (decision.shouldForceBlock() || options.is_sequence) {
            if (is_blocked) blockAll(stage);
            return;
        }
        static const map<string, int> thresholds = {{"critical", 4}, {"high", 3}, {"medium", 2}};
        for (auto &level : blocked_at) {
            if (level.second.empty() && threat >= thresholds.at(level.first)) level.second = stage;
        }
    }

    void
    readBest(const RecordingTransaction &transaction, const ValueRecorder &recorder, Best &best) const
    {
        if (!options.is_recorded || !transaction.isSuspicious()) return;
        best.is_there = true;
        Waf2ScanResult &result = best.result;
        size_t index;
        const Scan *scan = recorder.findBest(index);
        const bool is_token = scan == nullptr;
        if (is_token) {
            if (!has(transaction.getKeywordMatches(), "alg:none")) throw logic_error("the best finding has no origin");
            best.origin = "\"jwt\"";
            // An earlier finding can be a part of it.
            const Scan *earlier = nullptr;
            for (const Value &value : recorder.values) {
                for (const Scan &other : value.scans) {
                    if (other.is_accepted && other.scored.score == transaction.getScore()) earlier = &other;
                }
            }
            if (earlier != nullptr) result = earlier->scored;
        } else {
            best.origin = to_string(index);
            result = scan->scored;
        }
        result.location = transaction.getLocation();
        result.param_name = transaction.getParam();
        result.unescaped_line = transaction.getSample();
        result.score = transaction.getScore();
        result.keyword_matches = transaction.getKeywordMatches();
        result.filtered_keywords = transaction.getFilteredKeywords();
        result.keywordsAfterFilter = transaction.getKeywordsAfterFilter();
        result.keywordCombinations = transaction.getKeywordsCombinations();
        result.scoreArray = transaction.getScoreArray();
        best.attack_types = attackTypes(result, *signatures, is_token);
    }

    // The attack types in the log are those of the engine. This also shows whether the finding was read correctly.
    void
    finish(RecordingTransaction &transaction, const Best &best) const
    {
        transaction.collectFoundPatterns();
        const string types = transaction.buildAttackTypes();
        if (best.is_there && types != Waap::Util::setToString(best.attack_types, false)) {
            throw logic_error("the attack types are not those of the engine: " + types);
        }
    }

    string
    printValues(bool for_hash) const
    {
        return jsonList(values, [for_hash] (const Value &value) { return value.print(for_hash); });
    }

    shared_ptr<States> states;
    shared_ptr<Signatures> signatures;
    RequestOptions options;

    string method;
    string uri;
    vector<pair<string, string>> headers;
    vector<string> chunks;
    string source = "192.0.2.1";
    string source_identifier;

    vector<Value> values;
    vector<string> notes;
    Best best_head;
    Best best_body;
    // JSON, empty if there is none
    string stage2_head;
    string stage2_end;
    string limit_head;
    string limit_body;
    string limit_name;
    vector<pair<string, string>> blocked_at; // level and stage, empty if the request passes
    uint64_t errors = 0;
};

unique_ptr<Case>
readRequest(JsonObject &line, const Engine &engine)
{
    return unique_ptr<Case>(new Request(line, engine));
}

} // namespace Oracle
