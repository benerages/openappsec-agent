// The policy (--policy FILE) is a JSON object, all fields are optional:
//
// {"practice":{"webAttackMitigationAction":"Low"},
//  "exceptions":[{"match":{"type":"operator","op":"and","items":[
//                   {"type":"condition","op":"equals","key":"url","value":["/a"]},
//                   {"type":"condition","op":"equals","key":"paramName","value":["q"]}]},
//                 "behavior":{"id":"1","key":"action","value":"ignore"}}],
//  "parameters":{"max_body_size":"1000"}}
//
// practice    more fields for the practice of the agent, or other values for them. "webAttackMitigationAction" is the
//             lowest confidence that blocks: "Low" is critical, "Balanced" high and "High" medium. Without --sequence
//             it stays "Low", because one run gives the verdicts for all three
// exceptions  in the form that the agent writes for its own rules. Actions are "ignore" ("skip" in a local policy),
//             "accept" and "reject" ("drop"), or "ignore" for the key "log" ("suppressLog"). Operators are "and" and
//             "or". Like in the agent, each exception is set twice: for the parameters and as an override of the
//             practice
// parameters  the advanced settings of the practice
//
// The state (--state DIR) is a folder with the learned data of one asset: the files <number>.data of the agent.

#include "oracle_state.h"

#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <boost/regex.hpp>
#include <fstream>
#include <iterator>
#include <set>
#include <sstream>
#include <stdexcept>
#include <vector>

#include "../DeepAnalyzer.h"
#include "../WaapAssetState.h"
#include "../WaapConfigApplication.h"
#include "../Waf2Util.h"
#include "cereal/external/rapidjson/stringbuffer.h"
#include "cereal/external/rapidjson/writer.h"
#include "config.h"
#include "generic_rulebase/parameters_config.h"
#include "oracle_json.h"

using namespace std;

namespace Oracle {

// The counters of parameters. The engine reads them from this path, whatever the folder of the other files is.
static const string counters_name = "3.data";
static const string counters_folder = "/etc/cp/conf/waap";

static bool
exists(const string &path)
{
    struct stat info;
    return stat(path.c_str(), &info) == 0;
}

static vector<string>
namesIn(const string &folder)
{
    DIR *directory = opendir(folder.c_str());
    if (directory == nullptr) throw runtime_error("cannot read the folder " + folder);
    vector<string> names;
    while (dirent *entry = readdir(directory)) {
        const string name = entry->d_name;
        if (name != "." && name != "..") names.push_back(name);
    }
    closedir(directory);
    sort(names.begin(), names.end());
    return names;
}

static void
writeFile(const string &path, const string &content)
{
    ofstream file(path, ios::binary);
    if (!file.write(content.data(), content.size()).flush()) throw runtime_error("cannot write " + path);
}

DataFolder::DataFolder(const string &waap_data)
{
    if (exists(counters_folder + "/" + counters_name)) {
        throw runtime_error("this machine has learned data of an agent, the tool would read and change them");
    }
    char name[] = "/tmp/request_oracle.XXXXXX";
    if (mkdtemp(name) == nullptr) throw runtime_error("cannot make a folder in /tmp");
    folder = name;
    try {
        writeFile(path(), waap_data);
    } catch (...) {
        clear(true);
        rmdir(folder.c_str());
        throw;
    }
}

DataFolder::~DataFolder()
{
    clear(true);
    rmdir(folder.c_str());
}

void
DataFolder::clear(bool with_waap_data) const
{
    for (const string &name : namesIn(folder)) {
        const string file = folder + "/" + name;
        if (with_waap_data || file != path()) unlink(file.c_str());
    }
    const string counters = counters_folder + "/" + counters_name;
    if (learned.count(counters) > 0) unlink(counters.c_str());
}

string
DataFolder::addLearned(const string &source)
{
    string all;
    for (const string &name : namesIn(source)) {
        size_t digits = name.find_first_not_of("0123456789");
        if (digits == 0 || digits == string::npos || name.substr(digits) != ".data") continue;
        ifstream file(source + "/" + name, ios::binary);
        string content((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
        if (!file || content.empty()) throw runtime_error("cannot read " + source + "/" + name);
        if (!Waap::Util::isGzipped(content)) {
            rapidjson::Document document;
            document.Parse(content.data(), content.size());
            if (document.HasParseError()) throw runtime_error(source + "/" + name + " is not valid JSON");
        }
        if (name == counters_name) {
            if (!exists("/.dockerenv") && !exists("/run/.containerenv")) {
                throw runtime_error(counters_name + " has a fixed path and is only possible in a container");
            }
            for (const char *folder : {"/etc/cp", "/etc/cp/conf", "/etc/cp/conf/waap"}) mkdir(folder, 0755);
            learned[counters_folder + "/" + name] = content;
        } else {
            learned[folder + "/" + name] = content;
        }
        all += name + " " + to_string(content.size()) + "\n" + content;
    }
    if (learned.empty()) throw runtime_error("no learned data in " + source);
    restore();
    return all;
}

void
DataFolder::restore() const
{
    clear(false);
    for (const auto &file : learned) writeFile(file.first, file.second);
}

using Json = rapidjson::Value;

static string
write(const Json &value)
{
    rapidjson::StringBuffer buffer;
    rapidjson::Writer<rapidjson::StringBuffer> writer(buffer);
    value.Accept(writer);
    return string(buffer.GetString(), buffer.GetSize());
}

// Makes the parts of the rule that the engine reads.
class PolicyReader
{
public:
    explicit PolicyReader(const string &text)
    {
        document.Parse(text.data(), text.size());
        if (document.HasParseError()) throw runtime_error("not valid JSON");
    }

    Policy
    read(bool is_sequence)
    {
        JsonObject fields(document);
        Policy policy;

        static const vector<pair<const char *, const char *>> defaults = {
            {"webAttackMitigationAction", "Low"}, {"practiceId", "1"}, {"practiceName", "practice"},
            {"assetName", "asset"}, {"ruleId", "1"}, {"ruleName", "rule"}, {"applicationUrls", ""},
            // With a name the engine would ask a service for the learned data of the asset.
            {"assetId", ""},
        };
        Json rule(rapidjson::kObjectType);
        if (const Json *practice = fields.find("practice")) {
            JsonObject checked(*practice);
            for (const char *name : {"assetId", "overrides", "waapParameters"}) {
                if (checked.has(name)) throw runtime_error(string("\"practice\" cannot have \"") + name + "\"");
            }
            rule.CopyFrom(*practice, memory());
        }
        for (const auto &field : defaults) {
            if (!rule.HasMember(field.first)) rule.AddMember(text(field.first), text(field.second), memory());
        }
        if (!rule.HasMember("webAttackMitigation")) rule.AddMember("webAttackMitigation", Json(true), memory());

        const Json &action = rule["webAttackMitigationAction"];
        static const map<string, string> levels = {{"Low", "critical"}, {"Balanced", "high"}, {"High", "medium"}};
        auto level = levels.find(action.IsString() ? action.GetString() : "");
        if (level == levels.end()) throw runtime_error("\"webAttackMitigationAction\" is Low, Balanced or High");
        policy.level = level->second;
        if (!is_sequence && policy.level != "critical") {
            throw runtime_error("another \"webAttackMitigationAction\" than Low needs --sequence");
        }

        if (const Json *parameters = fields.find("parameters")) {
            rule.AddMember("waapParameters", readParameters(*parameters), memory());
        }
        if (const Json *exceptions = fields.find("exceptions")) {
            policy.has_exceptions = readExceptions(*exceptions, rule);
        }
        fields.finish();

        load(write(rule), site);
        return policy;
    }

    // Only after everything was read, so that a wrong policy sets nothing.
    void
    apply() const
    {
        setConfiguration(site, string("WAAP"), string("WebApplicationSecurity"));
        if (!exceptions_text.empty()) {
            ParameterException exceptions;
            load(exceptions_text, exceptions);
            setConfiguration(exceptions, string("rulebase"), string("exception"));
        }
    }

private:
    rapidjson::Document::AllocatorType &memory() { return document.GetAllocator(); }
    Json text(const string &value) { return Json(value.data(), value.size(), memory()); }

    template <typename Config>
    static void
    load(const string &json, Config &config)
    {
        stringstream stream(json);
        cereal::JSONInputArchive archive(stream);
        config.load(archive);
    }

    Json
    readParameters(const Json &parameters)
    {
        JsonObject checked(parameters);
        Json result(rapidjson::kArrayType);
        for (auto member = parameters.MemberBegin(); member != parameters.MemberEnd(); ++member) {
            const string name = member->name.GetString();
            Json entry(rapidjson::kObjectType);
            entry.AddMember("key", text(name), memory());
            entry.AddMember("value", text(checked.text(name)), memory());
            result.PushBack(entry, memory());
        }
        return result;
    }

    bool
    readExceptions(const Json &exceptions, Json &rule)
    {
        if (!exceptions.IsArray()) throw runtime_error("\"exceptions\" has the wrong type");
        if (exceptions.Empty()) return false;
        Json overrides(rapidjson::kArrayType);
        for (auto item = exceptions.Begin(); item != exceptions.End(); ++item) {
            JsonObject exception(*item);
            JsonObject behavior(exception.get("behavior"));
            const string id = behavior.text("id"), key = behavior.text("key"), value = behavior.text("value");
            behavior.finish();
            if (id.empty()) throw runtime_error("an exception has no id");
            static const set<pair<string, string>> behaviors = {
                {"action", "ignore"}, {"action", "accept"}, {"action", "reject"}, {"log", "ignore"}
            };
            if (behaviors.count({key, value}) == 0) throw runtime_error("unknown behavior " + key + " " + value);

            Json parsed_behavior(rapidjson::kObjectType);
            parsed_behavior.AddMember(text(key), text(value), memory());
            Json override(rapidjson::kObjectType);
            override.AddMember("id", text(id), memory());
            override.AddMember("parsedBehavior", Json(rapidjson::kArrayType), memory());
            override["parsedBehavior"].PushBack(parsed_behavior, memory());
            override.AddMember("parsedMatch", readMatch(exception.get("match")), memory());
            exception.finish();
            overrides.PushBack(override, memory());
        }
        rule.AddMember("overrides", overrides, memory());
        exceptions_text = "{\"exceptions\":" + write(exceptions) + "}";
        return true;
    }

    // Returns the match in the form for the overrides.
    Json
    readMatch(const Json &value)
    {
        JsonObject match(value);
        const string type = match.text("type"), op = match.text("op");
        Json result(rapidjson::kObjectType);
        if (type == "operator") {
            if (op != "and" && op != "or") throw runtime_error("unknown operator " + op);
            const Json &items = match.get("items");
            if (!items.IsArray() || items.Size() < 2) throw runtime_error("an operator needs at least two items");
            // An override has two operands, the second one can have two again.
            result = readMatch(items[items.Size() - 1]);
            for (rapidjson::SizeType i = items.Size() - 1; i-- > 0;) {
                Json outer(rapidjson::kObjectType);
                outer.AddMember("operator", text(op), memory());
                outer.AddMember("operand1", readMatch(items[i]), memory());
                outer.AddMember("operand2", result, memory());
                result = outer;
            }
        } else if (type == "condition") {
            if (op != "equals") throw runtime_error("unknown op " + op + " of a condition");
            const string key = match.text("key");
            static const set<string> keys = {
                "sourceIP", "sourceIdentifier", "url", "hostName", "method", "indicator", "paramName", "paramValue",
                "paramLocation", "headerName", "headerValue"
            };
            if (keys.count(key) == 0) throw runtime_error("unknown key " + key + " of a condition");
            const Json &values = match.get("value");
            if (!values.IsArray() || values.Empty()) throw runtime_error("a condition needs a list of values");
            for (auto item = values.Begin(); item != values.End(); ++item) checkValue(key, *item);
            result.AddMember("operator", "basic", memory());
            result.AddMember("tag", text(key), memory());
            result.AddMember("values", Json(values, memory()), memory());
        } else {
            throw runtime_error("unknown type " + type + " of a match");
        }
        match.finish();
        return result;
    }

    // The engine leaves out an exception with a wrong value, without a message.
    static void
    checkValue(const string &key, const Json &value)
    {
        if (!value.IsString()) throw runtime_error("a value of a condition is no text");
        const string text = value.GetString();
        if (key == "sourceIP" || key == "sourceIdentifier") {
            Waap::Util::CIDRData range;
            if (!Waap::Util::isCIDR(text, range)) throw runtime_error(text + " is no address or network");
            return;
        }
        try {
            boost::regex pattern(text);
        } catch (const boost::regex_error &) {
            throw runtime_error(text + " is no valid pattern");
        }
    }

    rapidjson::Document document;
    WaapConfigApplication site;
    string exceptions_text;
};

Policy
setPolicy(const string &text, bool is_sequence)
{
    PolicyReader reader(text);
    Policy policy = reader.read(is_sequence);
    reader.apply();
    return policy;
}

// The engine calculates its scores again after 5000 keywords and pairs. One request can have many of them, but this
// happens only after its last decision.
static const size_t max_learned = 2500;
static const size_t max_requests = 1000;

States::States(
    const shared_ptr<Signatures> &_signatures, const DataFolder &_folder, DeepAnalyzer &_analyzer, Reset _reset
)
        :
    signatures(_signatures), folder(_folder), analyzer(_analyzer), reset(_reset)
{
    renew();
}

void
States::renew()
{
    // First the old one: it can delete files when it ends.
    state.reset();
    folder.restore();
    // no caches, so that each value is computed
    state = make_shared<WaapAssetState>(signatures, folder.path(), nullptr, 0, 0, 0);
    requests = 0;
    learned_count = 0;
}

void
States::prepare()
{
    if (reset == Reset::NEVER || requests == 0) return;
    analyzer.reset();
    if (reset == Reset::ALWAYS || learned_count >= max_learned || requests >= max_requests) renew();
}

void
States::used(size_t learned)
{
    requests++;
    learned_count += learned;
}

} // namespace Oracle
