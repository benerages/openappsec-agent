// What request_oracle does with one line of the input.
#ifndef __ORACLE_CASE_H__
#define __ORACLE_CASE_H__

#include <memory>
#include <string>

#include "oracle_json.h"

class Signatures;
class WaapAssetState;

namespace Oracle {

class Case
{
public:
    virtual ~Case() {}
    // The part that --bench measures. It can be called again and then gives the same result.
    virtual void run() = 0;
    // The fields of the answer after the id, each one with a comma in front.
    virtual std::string answer() const = 0;
};

// What all lines share. Nothing in it changes a later result.
struct Engine
{
    std::shared_ptr<Signatures> signatures;
    std::shared_ptr<WaapAssetState> state;
};

// Each function reads the fields that belong to its mode.
std::unique_ptr<Case> readDecoder(JsonObject &line, bool with_calls);
std::unique_ptr<Case> readApply(JsonObject &line, const Engine &engine);
std::unique_ptr<Case> readFunction(JsonObject &line, const Engine &engine);

} // namespace Oracle

#endif // __ORACLE_CASE_H__
