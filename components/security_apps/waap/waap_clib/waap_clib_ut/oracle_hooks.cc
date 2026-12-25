#include "oracle_hooks.h"

#include "../WaapAssetState.h"
#include "../WaapOpenRedirect.h"

using namespace std;

namespace Oracle {

RegexErrors regex_errors;

static Recorder *recorder = nullptr;
static const Signatures *signatures = nullptr;

enum class Search { OTHER, SCAN, CLEAN_HEADER };
static Search current_search = Search::OTHER;

class SearchScope
{
public:
    explicit SearchScope(Search search) : before(current_search) { current_search = search; }
    ~SearchScope() { current_search = before; }

private:
    Search before;
};

void setRecorder(Recorder *_recorder) { recorder = _recorder; }
void setSignatures(const Signatures *_signatures) { signatures = _signatures; }

bool
RecordingTransaction::isSkippedByOverride(const Waf2ScanResult &res)
{
    bool result = Waf2Transaction::isSkippedByOverride(res);
    if (recorder != nullptr) recorder->onSkipCheck(res, result);
    return result;
}

bool
RecordingTransaction::shouldIgnoreOverride(const Waf2ScanResult &res)
{
    bool result = Waf2Transaction::shouldIgnoreOverride(res);
    if (recorder != nullptr) recorder->onIgnoreCheck(res, result);
    return result;
}

bool
RecordingTransaction::reportScanResult(const Waf2ScanResult &res)
{
    bool result = Waf2Transaction::reportScanResult(res);
    if (recorder != nullptr) recorder->onReport(res, result);
    return result;
}

void
RecordingTransaction::addNote(const string &note)
{
    if (recorder != nullptr) recorder->onNote(note);
    Waf2Transaction::addNote(note);
}

static bool
isCleanHeaderPattern(const Regex *regex)
{
    if (signatures == nullptr) return false;
    for (const auto &header : signatures->headers_re) {
        if (header.second == regex) return true;
    }
    return false;
}

} // namespace Oracle

using namespace Oracle;

// The names after __real_ and __wrap_ are those that nm shows in libwaap_clib.a.
#define COLLECT(prefix) \
    prefix ## _ZN4Waap12OpenRedirect5State7collectEPKcmRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE
#define APPLY(prefix) \
    prefix ## _ZNK14WaapAssetState5applyERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEER14Waf2ScanResultS7_b5MaybeIS5_S5_E
#define HAS_MATCH(prefix) \
    prefix ## _ZNK5Regex8hasMatchERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE

extern "C" {

void COLLECT(__real_)(Waap::OpenRedirect::State *self, const char *v, size_t v_len, const string &host);

void
COLLECT(__wrap_)(Waap::OpenRedirect::State *self, const char *v, size_t v_len, const string &host)
{
    if (recorder != nullptr) recorder->onValue(string(v, v_len));
    COLLECT(__real_)(self, v, v_len, host);
}

bool
APPLY(__real_)(
    const WaapAssetState *self,
    const string &value,
    Waf2ScanResult &res,
    const string &stage,
    bool is_binary,
    const Maybe<string> split
);

bool
APPLY(__wrap_)(
    const WaapAssetState *self,
    const string &value,
    Waf2ScanResult &res,
    const string &stage,
    bool is_binary,
    const Maybe<string> split)
{
    bool is_suspicious;
    {
        SearchScope scope(Search::SCAN);
        is_suspicious = APPLY(__real_)(self, value, res, stage, is_binary, split);
    }
    if (recorder != nullptr) recorder->onScan(value, stage, is_suspicious, res);
    return is_suspicious;
}

bool HAS_MATCH(__real_)(const Regex *self, const string &value);

bool
HAS_MATCH(__wrap_)(const Regex *self, const string &value)
{
    // In a scan every search belongs to the scan.
    if (current_search != Search::OTHER || !isCleanHeaderPattern(self)) return HAS_MATCH(__real_)(self, value);
    regex_errors.header_checks++;
    SearchScope scope(Search::CLEAN_HEADER);
    return HAS_MATCH(__real_)(self, value);
}

int
__real_pcre2_match_8(
    const pcre2_code_8 *code,
    PCRE2_SPTR8 subject,
    PCRE2_SIZE length,
    PCRE2_SIZE start,
    uint32_t options,
    pcre2_match_data_8 *match_data,
    pcre2_match_context_8 *context
);

int
__wrap_pcre2_match_8(
    const pcre2_code_8 *code,
    PCRE2_SPTR8 subject,
    PCRE2_SIZE length,
    PCRE2_SIZE start,
    uint32_t options,
    pcre2_match_data_8 *match_data,
    pcre2_match_context_8 *context)
{
    int result = __real_pcre2_match_8(code, subject, length, start, options, match_data, context);
    regex_errors.searches++;
    if (result < PCRE2_ERROR_NOMATCH) {
        switch (current_search) {
            case Search::SCAN: regex_errors.scan++; break;
            case Search::CLEAN_HEADER: regex_errors.clean_header++; break;
            case Search::OTHER: regex_errors.other++; break;
        }
    }
    return result;
}

} // extern "C"
