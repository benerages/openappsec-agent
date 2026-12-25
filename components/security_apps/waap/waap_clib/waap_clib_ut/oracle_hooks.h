// Shows what happens inside the engine, without a change to its sources.
//
// A subclass of the transaction sees the calls of its virtual functions. The other functions are replaced when the
// tool is linked, see the option --wrap in CMakeLists.txt. A wrong name there gives no error, the hook is then never
// called. The self-test in request_oracle.cc finds that.
#ifndef __ORACLE_HOOKS_H__
#define __ORACLE_HOOKS_H__

#include <cstdint>
#include <string>

#include "../Waf2Engine.h"

namespace Oracle {

// Receives what happens during a request. All functions do nothing by default.
class Recorder
{
public:
    virtual ~Recorder() {}
    // A value reaches the scanner. Called before everything else that is done with the value.
    virtual void onValue(const std::string &) {}
    // The scan of a name or a value: its input, the stage, whether it is suspicious, and the raw result.
    virtual void onScan(const std::string &, const std::string &, bool, const Waf2ScanResult &) {}
    virtual void onSkipCheck(const Waf2ScanResult &, bool) {}
    // Called twice for each suspicious name or value, the second time with the complete score.
    virtual void onIgnoreCheck(const Waf2ScanResult &, bool) {}
    // The last argument is true if this result is now the best one.
    virtual void onReport(const Waf2ScanResult &, bool) {}
    virtual void onNote(const std::string &) {}
};

// The recorder that the hooks call, or null.
void setRecorder(Recorder *recorder);

class RecordingTransaction : public Waf2Transaction
{
public:
    explicit RecordingTransaction(std::shared_ptr<WaapAssetState> state) : Waf2Transaction(state) {}

    bool isSkippedByOverride(const Waf2ScanResult &res) override;
    bool shouldIgnoreOverride(const Waf2ScanResult &res) override;
    bool reportScanResult(const Waf2ScanResult &res) override;
    void addNote(const std::string &note) override;
};

// Searches that ended with an error. An answer with such a search is not used for a comparison.
struct RegexErrors
{
    uint64_t searches = 0; // all searches, also without an error
    uint64_t scan = 0; // in WaapAssetState::apply
    uint64_t clean_header = 0; // in the check whether a header has its usual format
    uint64_t header_checks = 0; // how many such checks there were
    uint64_t other = 0;
};

// Counts from the start of the process. The caller may set it to zero.
extern RegexErrors regex_errors;

// The patterns for the usual format of headers belong to these signatures.
void setSignatures(const Signatures *signatures);

} // namespace Oracle

#endif // __ORACLE_HOOKS_H__
