// The mode "decoder": the fields that one parser of the agent finds.
//
// {"id":1,"parser":"multipart","args":{"boundary":"<b64>"},"chunks":["<b64>"]}
// {"id":1,"fields":[["<b64 path>","<b64 value>"]],"error":false}
//
// With --calls also "calls":[["<b64 path>","<b64 value>",3]], one entry for each call of the receiver with its flags:
// 1 for the first part of a value, 2 for the last one.
//
// parser                                    args (default)
// urlencoded                                separator ("&"), percent (true), plus (true)
// pairs                                     separator ("&"), percent (false), plus (false)
// delimiter, segments                       separator, name
// multipart                                 boundary, base64
// file                                      type: "png", "jpeg" or "pdf"
// sensor                                    source: "sensor-data" or "unknown"
// raw                                       key, base64
// json percent xml html confluence pdf binary gzip screened-json php graphql header-value content-type      none
//
// content-type finds no fields. The answer has two instead, "type" and "boundary". An empty boundary means that
// there is none.

#include "oracle_case.h"

#include <functional>
#include <stdexcept>
#include <utility>
#include <vector>

#include "../ContentTypeParser.h"
#include "../PHPSerializedDataParser.h"
#include "../ParserBinary.h"
#include "../ParserBinaryFile.h"
#include "../ParserConfluence.h"
#include "../ParserDelimiter.h"
#include "../ParserGql.h"
#include "../ParserGzip.h"
#include "../ParserHTML.h"
#include "../ParserHdrValue.h"
#include "../ParserJson.h"
#include "../ParserKnownBenignSkipper.h"
#include "../ParserMultipartForm.h"
#include "../ParserPDF.h"
#include "../ParserPairs.h"
#include "../ParserPercentEncode.h"
#include "../ParserRaw.h"
#include "../ParserScreenedJson.h"
#include "../ParserUrlEncode.h"
#include "../ParserXML.h"

using namespace std;

namespace Oracle {

struct Call
{
    string path;
    string value;
    int flags;
};

// Collects the fields. A long value arrives in several calls, only the first one has the flag FIRST.
class Collector : public IParserReceiver
{
public:
    explicit Collector(bool _with_calls) : with_calls(_with_calls) {}

    int
    onKv(const char *k, size_t k_len, const char *v, size_t v_len, int flags, size_t) override
    {
        if ((flags & BUFFERED_RECEIVER_F_FIRST) || fields.empty()) {
            fields.emplace_back(string(k, k_len), string(v, v_len));
        } else {
            fields.back().second.append(v, v_len);
        }
        if (with_calls) calls.push_back(Call{string(k, k_len), string(v, v_len), flags});
        return 0;
    }

    vector<pair<string, string>> fields;
    vector<Call> calls;

private:
    bool with_calls;
};

// A parser that writes to a receiver of its own instead of the one of BufferedParser.
template <typename Parser>
class DirectParser : public ParserBase
{
public:
    template <typename... Args>
    DirectParser(IParserReceiver &collector, size_t depth, const Args &... args)
            :
        receiver(collector, depth),
        parser(receiver, args...)
    {
    }

    size_t push(const char *data, size_t length) override { return parser.push(data, length); }
    void finish() override { parser.finish(); }
    const string &name() const override { return parser.name(); }
    bool error() const override { return parser.error(); }
    size_t depth() override { return parser.depth(); }

private:
    BufferedReceiver receiver;
    Parser parser;
};

using MakeParser = function<unique_ptr<ParserBase>(IParserReceiver &)>;

template <typename Parser, typename... Args>
static MakeParser
buffered(Args... args)
{
    return [args...] (IParserReceiver &receiver) {
        return unique_ptr<ParserBase>(new BufferedParser<Parser>(receiver, 1, args...));
    };
}

class Decoder : public Case
{
public:
    Decoder(MakeParser _make, vector<string> &&_chunks, bool _is_content_type, bool _with_calls)
            :
        make(_make),
        chunks(move(_chunks)),
        is_content_type(_is_content_type),
        with_calls(_with_calls)
    {
    }

    void
    run() override
    {
        collector.reset(new Collector(with_calls));
        unique_ptr<ParserBase> parser = make(*collector);
        for (const string &chunk : chunks) {
            parser->push(chunk.data(), chunk.size());
        }
        parser->finish();
        error = parser->error();
        if (is_content_type) {
            const ContentTypeParser &found = static_cast<const ContentTypeParser &>(*parser);
            collector->fields = {{"type", found.contentTypeDetected}, {"boundary", found.boundaryFound}};
        }
    }

    string
    answer() const override
    {
        string result = ",\"fields\":" + jsonList(collector->fields, [] (const pair<string, string> &field) {
            return "[" + jsonBytes(field.first) + "," + jsonBytes(field.second) + "]";
        });
        result += ",\"error\":" + jsonFlag(error);
        if (with_calls) {
            result += ",\"calls\":" + jsonList(collector->calls, [] (const Call &call) {
                return "[" + jsonBytes(call.path) + "," + jsonBytes(call.value) + "," + to_string(call.flags) + "]";
            });
        }
        return result;
    }

private:
    MakeParser make;
    vector<string> chunks;
    bool is_content_type;
    bool with_calls;
    unique_ptr<Collector> collector;
    bool error = false;
};

static char
readSeparator(JsonObject &args)
{
    const string separator = args.text("separator");
    if (separator.size() != 1) throw runtime_error("a separator is one byte");
    return separator[0];
}

static Waap::Util::BinaryFileType
readFileType(JsonObject &args)
{
    const string type = args.text("type");
    if (type == "png") return Waap::Util::FILE_TYPE_PNG;
    if (type == "jpeg") return Waap::Util::FILE_TYPE_JPEG;
    if (type == "pdf") return Waap::Util::FILE_TYPE_PDF;
    throw runtime_error("unknown file type");
}

static Waap::Util::KnownSourceType
readSource(JsonObject &args)
{
    const string source = args.text("source");
    if (source == "sensor-data") return Waap::Util::SOURCE_TYPE_SENSOR_DATA;
    if (source == "unknown") return Waap::Util::SOURCE_TYPE_UNKNOWN;
    throw runtime_error("unknown source");
}

static MakeParser
readParser(const string &name, JsonObject &args)
{
    if (name == "json") return buffered<ParserJson>();
    if (name == "percent") return buffered<ParserPercentEncode>();
    if (name == "xml") return buffered<ParserXML>();
    if (name == "html") return buffered<ParserHTML>();
    if (name == "confluence") return buffered<ParserConfluence>();
    if (name == "pdf") return buffered<ParserPDF>();
    if (name == "binary") return buffered<ParserBinary>();
    if (name == "gzip") return buffered<ParserGzip>();
    if (name == "screened-json") return buffered<ParserScreenedJson>();
    if (name == "php") return buffered<PHPSerializedDataParser>();
    if (name == "graphql") return buffered<ParserGql>();
    if (name == "file") return buffered<ParserBinaryFile>(false, readFileType(args));
    if (name == "sensor") return buffered<ParserKnownBenignSkipper>(readSource(args));

    if (name == "urlencoded" || name == "pairs") {
        char separator = args.has("separator") ? readSeparator(args) : '&';
        if (name == "pairs") {
            return buffered<ParserPairs>(separator, args.flag("percent", false), args.flag("plus", false));
        }
        return buffered<ParserUrlEncode>(separator, args.flag("percent", true), args.flag("plus", true));
    }
    if (name == "delimiter" || name == "segments") {
        char separator = readSeparator(args);
        const string part_name = args.text("name");
        if (name == "delimiter") return buffered<ParserDelimiter>(separator, part_name);
        return [separator, part_name] (IParserReceiver &receiver) {
            return unique_ptr<ParserBase>(
                new DirectParser<ParserDelimiter>(receiver, 0, size_t(0), separator, part_name)
            );
        };
    }
    if (name == "multipart") {
        const string boundary = args.bytes("boundary");
        return [boundary] (IParserReceiver &receiver) {
            return unique_ptr<ParserBase>(
                new BufferedParser<ParserMultipartForm>(receiver, 1, boundary.data(), boundary.size())
            );
        };
    }
    if (name == "raw") {
        const string key = args.bytes("key");
        return [key] (IParserReceiver &receiver) {
            return unique_ptr<ParserBase>(new DirectParser<ParserRaw>(receiver, 0, size_t(0), key));
        };
    }
    if (name == "header-value") {
        return [] (IParserReceiver &receiver) {
            return unique_ptr<ParserBase>(new DirectParser<ParserHdrValue>(receiver, 1));
        };
    }
    if (name == "content-type") {
        return [] (IParserReceiver &) { return unique_ptr<ParserBase>(new ContentTypeParser()); };
    }
    throw runtime_error("unknown parser");
}

unique_ptr<Case>
readDecoder(JsonObject &line, bool with_calls)
{
    const string name = line.text("parser");
    static const rapidjson::Value no_args(rapidjson::kObjectType);
    JsonObject args(line.has("args") ? line.get("args") : no_args);
    MakeParser make = readParser(name, args);
    args.finish();

    vector<string> chunks = line.bytesList("chunks");
    for (const string &chunk : chunks) {
        // Empty chunks are not part of the format.
        if (chunk.empty()) throw runtime_error("a chunk is empty");
    }
    return unique_ptr<Case>(new Decoder(make, move(chunks), name == "content-type", with_calls));
}

} // namespace Oracle
