// What the engine knows before a request: its policy and what it has learned.
#ifndef __ORACLE_STATE_H__
#define __ORACLE_STATE_H__

#include <cstddef>
#include <map>
#include <memory>
#include <string>

class DeepAnalyzer;
class Signatures;
class WaapAssetState;

namespace Oracle {

// A folder of its own for waap.data. The engine also reads, writes and deletes files with learned data next to it.
class DataFolder
{
public:
    explicit DataFolder(const std::string &waap_data);
    ~DataFolder();
    DataFolder(const DataFolder &) = delete;
    DataFolder &operator=(const DataFolder &) = delete;

    // The path of waap.data.
    std::string path() const { return folder + "/waap.data"; }

    // Takes over the learned data of an agent, the files <number>.data in this folder. Returns their hash.
    std::string addLearned(const std::string &source);

    // Puts the files with learned data back as they were given, and removes all others.
    void restore() const;

private:
    void clear(bool with_waap_data) const;

    std::string folder;
    std::map<std::string, std::string> learned; // path and content
};

struct Policy
{
    std::string level = "critical"; // the lowest confidence that blocks
    bool has_exceptions = false;
};

// Sets the policy of the engine. The text is that of the file for --policy, see oracle_state.cc. Another level than
// "critical" is only possible for a sequence.
Policy setPolicy(const std::string &text, bool is_sequence);

// The learned state for the next request.
class States
{
public:
    enum class Reset {
        IF_NEEDED, // as long as nothing that was learned changes a later result
        ALWAYS,
        NEVER // for a sequence
    };

    States(
        const std::shared_ptr<Signatures> &signatures, const DataFolder &folder, DeepAnalyzer &analyzer, Reset reset
    );

    const std::shared_ptr<WaapAssetState> &current() const { return state; }

    // Must be called before each request.
    void prepare();

    // Must be called after each request, with the number of its keywords and pairs.
    void used(size_t learned);

private:
    void renew();

    std::shared_ptr<Signatures> signatures;
    const DataFolder &folder;
    DeepAnalyzer &analyzer;
    Reset reset;
    std::shared_ptr<WaapAssetState> state;
    size_t requests = 0;
    size_t learned_count = 0;
};

} // namespace Oracle

#endif // __ORACLE_STATE_H__
