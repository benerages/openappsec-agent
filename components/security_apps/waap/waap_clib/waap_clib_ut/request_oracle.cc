// Prints what the engine finds in single values, to compare another implementation with it. Only for tests.
//
// request_oracle --data DIR --mode MODE < cases.jsonl > answers.jsonl
//
// --data DIR             folder with waap.data, it is only read
// --mode MODE            decoder, apply or function. The formats are described in oracle_decoder.cc and oracle_value.cc
// --isolate fork|reuse   fork (default): a new process for each line. reuse: one process for all lines, a new one only
//                        after a line that ended it. Both give the same answers
// --timeout SECONDS      limit for one line, 10 by default
// --calls                mode decoder: print each call of the receiver, too
// --bench N              run all lines N times in one process and print only the CPU time per line and the memory
// --test-abort ID        for the tests: the process ends itself at this line
// --test-hang ID         for the tests: the process does not finish this line
//
// The first line of the output describes the tool and its data. Then follows one line for each line of the input, in
// the same order. If a line ends the process, takes too long or throws an exception, its answer is
// {"id":1,"error":"..."}.
// An answer with "other_regex_errors" is not reliable: that many searches ended with an error, not with a result.
//
// Exit codes: 0 all lines have an answer. 1 wrong options or a line that does not have the format, the output then ends
// before this line. 2 the self-test did not reach every hook.

#include <fcntl.h>
#include <openssl/sha.h>
#include <poll.h>
#include <signal.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <string>
#include <vector>

#include "../DeepAnalyzer.h"
#include "../WaapAssetState.h"
#include "../WaapAssetStatesManager.h"
#include "../WaapConfigApplication.h"
#include "config.h"
#include "config_component.h"
#include "debug.h"
#include "environment.h"
#include "i_agent_details.h"
#include "i_mainloop.h"
#include "i_time_get.h"
#include "oracle_case.h"
#include "oracle_hooks.h"

using namespace std;
using namespace Oracle;

static const string agent_version = "v1.1.38-8";

static const int exit_failure = 1;
static const int exit_self_test = 2;

// Answers and messages of this tool. The engine and its libraries write messages to the standard output and the
// standard error output, too. These would get between the answers, so both lead nowhere and the tool uses copies of
// them.
static FILE *answer_file = nullptr;
static FILE *message_file = nullptr;

static FILE *
takeOver(int fd, int nowhere)
{
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    FILE *file = copy < 0 ? nullptr : fdopen(copy, "w");
    return file != nullptr && dup2(nowhere, fd) == fd ? file : nullptr;
}

static bool
takeOverOutputs()
{
    int nowhere = open("/dev/null", O_WRONLY | O_CLOEXEC);
    if (nowhere < 0) return false;
    answer_file = takeOver(STDOUT_FILENO, nowhere);
    message_file = takeOver(STDERR_FILENO, nowhere);
    return answer_file != nullptr && message_file != nullptr;
}

static void
print(FILE *file, const string &text)
{
    fwrite(text.data(), 1, text.size(), file);
}

static void
complain(const string &message)
{
    print(message_file, message + "\n");
    fflush(message_file);
}

// The surroundings of the engine. Nothing in them depends on the time or on the machine.

class FixedTime : public Singleton::Provide<I_TimeGet>::SelfInterface
{
public:
    chrono::microseconds getMonotonicTime() override { return chrono::microseconds(0); }
    chrono::microseconds getWalltime() override { return chrono::microseconds(0); }
    string getWalltimeStr() override { return "1970-01-01T00:00:00.000000"; }
    string getWalltimeStr(const chrono::microseconds &) override { return getWalltimeStr(); }
    string getLocalTimeStr() override { return getWalltimeStr(); }
};

// Never runs a routine. What the engine learns takes effect only in routines.
class NoMainLoop : public Singleton::Provide<I_MainLoop>::SelfInterface
{
public:
    using Time = chrono::microseconds;

    RoutineID addOneTimeRoutine(RoutineType, Routine, const string &, bool) override { return ++last; }
    RoutineID addRecurringRoutine(RoutineType, Time, Routine, const string &, bool) override { return ++last; }
    RoutineID
    addBalancedIntervalRoutine(RoutineType, Time, Routine, const string &, Time, bool) override
    {
        return ++last;
    }
    RoutineID addFileRoutine(RoutineType, int, Routine, const string &, bool) override { return ++last; }
    bool doesRoutineExist(RoutineID) override { return false; }
    Maybe<RoutineID> getCurrentRoutineId() const override { return genError("no routine runs"); }
    void updateCurrentStress(bool) override {}
    void run() override {}
    void yield(bool) override {}
    void yield(Time) override {}
    void stopAll() override {}
    void stop() override {}
    void stop(RoutineID) override {}
    void halt() override {}
    void halt(RoutineID) override {}
    void resume(RoutineID) override {}

private:
    RoutineID last = 0;
};

class OfflineAgent : public Singleton::Provide<I_AgentDetails>::SelfInterface
{
public:
    void setFogPort(const uint16_t) override {}
    void setSSLFlag(const bool) override {}
    void setFogDomain(const string &) override {}
    void setProfileId(const string &) override {}
    void setTenantId(const string &) override {}
    Maybe<uint16_t> getFogPort() const override { return genError("offline"); }
    bool getSSLFlag() const override { return false; }
    Maybe<string> getFogDomain() const override { return genError("offline"); }
    string getTenantId() const override { return ""; }
    string getProfileId() const override { return ""; }
    string getRegisteredServer() const override { return ""; }
    Maybe<string> getProxy() const override { return genError("offline"); }
    void setProxy(const string &) override {}
    void setAgentId(const string &) override {}
    string getAgentId() const override { return ""; }
    void setOrchestrationMode(OrchestrationMode) override {}
    void setRegisteredServer(const string &) override {}
    OrchestrationMode getOrchestrationMode() const override { return OrchestrationMode::OFFLINE; }
    string getAccessToken() const override { return ""; }
    void loadAccessToken() override {}
    bool isOpenAppsecAgent() const override { return true; }
    void setOpenSSLDir(const string &) override {}
    Maybe<string> getOpenSSLDir() const override { return genError("offline"); }
    bool readAgentDetails() override { return true; }
    bool writeAgentDetails() override { return true; }
    void setClusterId(const string &) override {}
};

struct Surroundings
{
    FixedTime time;
    NoMainLoop mainloop;
    OfflineAgent details;
    ::Environment environment;
    ConfigComponent config;
    WaapAssetStatesManager states;
    DeepAnalyzer analyzer;
};

// A folder of its own for waap.data. The engine also reads and deletes files with learned data next to it.
class PrivateFolder
{
public:
    explicit PrivateFolder(const string &data)
    {
        char name[] = "/tmp/request_oracle.XXXXXX";
        if (mkdtemp(name) == nullptr) throw runtime_error("cannot make a folder in /tmp");
        folder = name;
        ofstream file(path(), ios::binary);
        if (!file.write(data.data(), data.size()).flush()) {
            remove();
            throw runtime_error("cannot write to /tmp");
        }
    }

    ~PrivateFolder() { remove(); }

    string path() const { return folder + "/waap.data"; }

private:
    void
    remove()
    {
        unlink(path().c_str());
        rmdir(folder.c_str());
    }

    string folder;
};

struct Options
{
    string data;
    string mode = "request";
    string isolate = "fork";
    int timeout = 10;
    bool calls = false;
    uint64_t bench = 0;
    bool has_test_abort = false;
    uint64_t test_abort = 0;
    bool has_test_hang = false;
    uint64_t test_hang = 0;
};

static uint64_t
parseNumber(const string &option, const string &text)
{
    if (text.empty() || text.size() > 18 || text.find_first_not_of("0123456789") != string::npos) {
        throw runtime_error(option + " needs a number");
    }
    return stoull(text);
}

static Options
parseOptions(int argc, char **argv)
{
    Options options;
    for (int i = 1; i < argc; i++) {
        const string option = argv[i];
        if (option == "--calls") {
            options.calls = true;
            continue;
        }
        if (i + 1 == argc) throw runtime_error("unknown option or no value: " + option);
        const string value = argv[++i];
        if (option == "--data") {
            options.data = value;
        } else if (option == "--mode") {
            options.mode = value;
        } else if (option == "--isolate") {
            options.isolate = value;
        } else if (option == "--timeout") {
            const uint64_t timeout = parseNumber(option, value);
            if (timeout < 1 || timeout > 3600) throw runtime_error("--timeout is 1 to 3600");
            options.timeout = timeout;
        } else if (option == "--bench") {
            options.bench = parseNumber(option, value);
            if (options.bench == 0) throw runtime_error("--bench needs at least 1");
        } else if (option == "--test-abort") {
            options.has_test_abort = true;
            options.test_abort = parseNumber(option, value);
        } else if (option == "--test-hang") {
            options.has_test_hang = true;
            options.test_hang = parseNumber(option, value);
        } else {
            throw runtime_error("unknown option: " + option);
        }
    }
    if (options.data.empty()) throw runtime_error("--data is missing");
    if (options.mode != "decoder" && options.mode != "apply" && options.mode != "function") {
        throw runtime_error("--mode is decoder, apply or function");
    }
    if (options.isolate != "fork" && options.isolate != "reuse") throw runtime_error("--isolate is fork or reuse");
    return options;
}

static string
readFile(const string &path)
{
    ifstream file(path, ios::binary);
    string content((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
    if (!file || content.empty()) throw runtime_error("cannot read " + path);
    return content;
}

static string
sha256(const string &data)
{
    unsigned char hash[SHA256_DIGEST_LENGTH];
    SHA256(reinterpret_cast<const unsigned char *>(data.data()), data.size(), hash);
    string result;
    char hex[3];
    for (unsigned char byte : hash) {
        snprintf(hex, sizeof(hex), "%02x", byte);
        result += hex;
    }
    return result;
}

static string
headerLine(const Options &options, const string &data)
{
    char pcre2[64] = "";
    pcre2_config_8(PCRE2_CONFIG_VERSION, pcre2);
#if defined(__x86_64__)
    const string arch = "x86_64";
#elif defined(__aarch64__)
    const string arch = "aarch64";
#else
#error "this architecture has no name here"
#endif
    return
        "{\"tool\":\"request_oracle\",\"format\":1,\"agent\":" + jsonText(agent_version) +
        ",\"arch\":" + jsonText(arch) +
        ",\"pcre2\":" + jsonText(pcre2) +
        ",\"waap_data\":" + jsonText(sha256(data)) +
        ",\"state\":\"fresh\",\"isolate\":" + jsonText(options.isolate) +
        ",\"char_signed\":" + jsonFlag(char(-1) < 0) + "}\n";
}

// The self-test: one request must reach every hook.

class CountingRecorder : public Recorder
{
public:
    void onValue(const string &) override { values++; }
    void onScan(const string &, const string &, bool, const Waf2ScanResult &) override { scans++; }
    void onSkipCheck(const Waf2ScanResult &, bool) override { skip_checks++; }
    void onIgnoreCheck(const Waf2ScanResult &, bool) override { ignore_checks++; }
    void onReport(const Waf2ScanResult &, bool) override { reports++; }
    void onNote(const string &) override { notes++; }

    int values = 0;
    int scans = 0;
    int skip_checks = 0;
    int ignore_checks = 0;
    int reports = 0;
    int notes = 0;
};

static void
configure()
{
    stringstream rule(
        R"({"webAttackMitigation": true, "webAttackMitigationAction": "Low", "practiceId": "1",)"
        R"( "practiceName": "practice", "assetId": "", "assetName": "asset", "ruleId": "1", "ruleName": "rule",)"
        R"( "applicationUrls": ""})"
    );
    cereal::JSONInputArchive archive(rule);
    WaapConfigApplication site;
    site.load(archive);
    setConfiguration(site, "WAAP", "WebApplicationSecurity");
}

static bool
selfTest(const shared_ptr<WaapAssetState> &state)
{
    configure();
    CountingRecorder recorder;
    regex_errors = RegexErrors();
    setRecorder(&recorder);

    RecordingTransaction transaction(state);
    transaction.setIndex(1);
    transaction.start();
    transaction.set_transaction_remote("192.0.2.1", 1234);
    transaction.set_transaction_local("192.0.2.2", 80);
    transaction.set_method("POST");
    transaction.set_uri("/search?q=1%27%20union%20select%20password%20from%20users--%20");
    transaction.start_request_hdrs();
    const vector<pair<string, string>> headers = {
        {"Host", "example.com"}, {"Cookie", "theme=dark"}, {"If-Match", "\"1\""}, {"X-Note", "hello"}
    };
    for (const auto &header : headers) {
        transaction.add_request_hdr(
            header.first.data(), header.first.size(), header.second.data(), header.second.size()
        );
    }
    transaction.end_request_hdrs();
    const string body = "a=b";
    transaction.start_request_body();
    transaction.add_request_body_chunk(body.data(), body.size());
    transaction.end_request_body();
    transaction.end_request();
    setRecorder(nullptr);

    bool is_complete = true;
    auto check = [&] (const char *hook, uint64_t count, uint64_t expected) {
        if (count >= expected) return;
        complain(
            string("self-test: ") + hook + " was called " + to_string(count) + " times, not " + to_string(expected)
        );
        is_complete = false;
    };
    // path, parameter, cookie, header, body
    check("State::collect", recorder.values, 5);
    check("WaapAssetState::apply", recorder.scans, 5);
    check("isSkippedByOverride", recorder.skip_checks, 5);
    check("shouldIgnoreOverride", recorder.ignore_checks, 2);
    check("reportScanResult", recorder.reports, 1);
    check("addNote", recorder.notes, 1);
    check("pcre2_match_8", regex_errors.searches, 1);
    check("Regex::hasMatch", regex_errors.header_checks, 1);
    return is_complete;
}

// In a process of its own, so that nothing of it stays.
static bool
runSelfTest(const shared_ptr<WaapAssetState> &state)
{
    pid_t child = fork();
    if (child < 0) throw runtime_error("cannot start a process");
    if (child == 0) {
        alarm(60);
        bool is_complete = false;
        try {
            is_complete = selfTest(state);
        } catch (const exception &e) {
            complain(string("self-test: ") + e.what());
        }
        _exit(is_complete ? 0 : exit_self_test);
    }
    int status;
    if (waitpid(child, &status, 0) != child) throw runtime_error("the self-test has no result");
    return WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

// One line of the input.
struct Line
{
    uint64_t id;
    unique_ptr<Case> content;
};

static Line
readLine(const string &text, const Options &options, const Engine &engine)
{
    rapidjson::Document document;
    document.Parse<rapidjson::kParseFullPrecisionFlag>(text.data(), text.size());
    if (document.HasParseError()) throw runtime_error("not valid JSON");
    JsonObject fields(document);

    Line line;
    line.id = fields.number("id");
    if (options.mode == "decoder") {
        line.content = readDecoder(fields, options.calls);
    } else if (options.mode == "apply") {
        line.content = readApply(fields, engine);
    } else {
        line.content = readFunction(fields, engine);
    }
    fields.finish();
    return line;
}

static string
answerLine(const Line &line)
{
    uint64_t errors_before = regex_errors.other;
    line.content->run();
    uint64_t errors = regex_errors.other - errors_before;
    string result = "{\"id\":" + to_string(line.id) + line.content->answer();
    if (errors > 0) result += ",\"other_regex_errors\":" + to_string(errors);
    return result + "}\n";
}

static string
errorLine(uint64_t id, const string &error)
{
    return "{\"id\":" + to_string(id) + ",\"error\":" + jsonText(error) + "}\n";
}

// A process that answers lines. It inherits the engine as it was loaded.
//
// Messages in both directions are a kind (one byte), a length and that many bytes. The process gets the text of a line
// ('L') and sends the id as soon as it knows it ('I'), and then the answer ('A'), an exception ('X') or why the line
// does not have the format ('B').
class Worker
{
public:
    Worker(const Options &_options, const Engine &_engine) : options(_options), engine(_engine) {}
    ~Worker() { stop(); }

    // Throws if the line does not have the format.
    string
    answer(const string &text)
    {
        if (child < 0) start();
        send(channel, 'L', text);

        auto deadline = chrono::steady_clock::now() + chrono::seconds(options.timeout);
        bool has_id = false;
        uint64_t id = 0;
        while (true) {
            char kind = 0;
            string content;
            Received received = receive(channel, kind, content, &deadline);
            if (received != Received::MESSAGE) {
                if (received == Received::TIMEOUT) kill(child, SIGKILL);
                const string error = received == Received::TIMEOUT ? "timeout" : "";
                const string end = stop();
                if (!has_id) throw runtime_error("the process ended while it read the line: " + end);
                return errorLine(id, error.empty() ? end : error);
            }
            if (kind == 'I') {
                memcpy(&id, content.data(), sizeof(id));
                has_id = true;
            } else if (kind == 'B') {
                throw runtime_error(content);
            } else {
                // After an exception the engine may not be as before.
                if (kind == 'X' || options.isolate == "fork") stop();
                return kind == 'X' ? errorLine(id, "exception: " + content) : content;
            }
        }
    }

private:
    enum class Received { MESSAGE, END, TIMEOUT };
    using Deadline = chrono::steady_clock::time_point;

    static bool
    sendBytes(int fd, const char *data, size_t size)
    {
        while (size > 0) {
            ssize_t sent = ::send(fd, data, size, MSG_NOSIGNAL);
            if (sent < 0 && errno == EINTR) continue;
            if (sent <= 0) return false;
            data += sent;
            size -= sent;
        }
        return true;
    }

    // If the other side has ended, the next receive() notices it.
    static void
    send(int fd, char kind, const string &content)
    {
        uint64_t size = content.size();
        string head(1, kind);
        head.append(reinterpret_cast<const char *>(&size), sizeof(size));
        if (sendBytes(fd, head.data(), head.size())) sendBytes(fd, content.data(), size);
    }

    static Received
    receiveBytes(int fd, char *data, size_t size, const Deadline *deadline)
    {
        while (size > 0) {
            if (deadline != nullptr) {
                auto rest = *deadline - chrono::steady_clock::now();
                auto left = chrono::duration_cast<chrono::milliseconds>(rest).count();
                pollfd waiting = {fd, POLLIN, 0};
                int ready = left > 0 ? poll(&waiting, 1, left) : 0;
                if (ready < 0 && errno == EINTR) continue;
                if (ready <= 0) return Received::TIMEOUT;
            }
            ssize_t received = recv(fd, data, size, 0);
            if (received < 0 && errno == EINTR) continue;
            if (received <= 0) return Received::END;
            data += received;
            size -= received;
        }
        return Received::MESSAGE;
    }

    static Received
    receive(int fd, char &kind, string &content, const Deadline *deadline)
    {
        char head[1 + sizeof(uint64_t)];
        Received received = receiveBytes(fd, head, sizeof(head), deadline);
        if (received != Received::MESSAGE) return received;
        kind = head[0];
        uint64_t size;
        memcpy(&size, head + 1, sizeof(size));
        content.resize(size);
        return size == 0 ? Received::MESSAGE : receiveBytes(fd, &content[0], size, deadline);
    }

    void
    start()
    {
        int sockets[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets) != 0) throw runtime_error("cannot make a socket");
        child = fork();
        if (child < 0) {
            close(sockets[0]);
            close(sockets[1]);
            throw runtime_error("cannot start a process");
        }
        if (child == 0) {
            close(sockets[0]);
            work(sockets[1]);
            _exit(0);
        }
        close(sockets[1]);
        channel = sockets[0];
    }

    // Returns how the process ended.
    string
    stop()
    {
        if (child < 0) return "";
        close(channel);
        int status = 0;
        while (waitpid(child, &status, 0) < 0 && errno == EINTR) {}
        child = -1;
        if (WIFSIGNALED(status)) return "signal: " + to_string(WTERMSIG(status));
        return "exit code: " + to_string(WEXITSTATUS(status));
    }

    void
    work(int fd) const
    {
        rlimit no_core = {0, 0};
        setrlimit(RLIMIT_CORE, &no_core);
        char kind;
        string text;
        while (receive(fd, kind, text, nullptr) == Received::MESSAGE) {
            Line line;
            try {
                line = readLine(text, options, engine);
            } catch (const exception &e) {
                send(fd, 'B', e.what());
                continue;
            }
            send(fd, 'I', string(reinterpret_cast<const char *>(&line.id), sizeof(line.id)));
            if (options.has_test_abort && line.id == options.test_abort) abort();
            while (options.has_test_hang && line.id == options.test_hang) sleep(1);
            try {
                send(fd, 'A', answerLine(line));
            } catch (const exception &e) {
                send(fd, 'X', e.what());
                return;
            }
        }
    }

    const Options &options;
    const Engine &engine;
    pid_t child = -1;
    int channel = -1;
};

class InputError : public runtime_error
{
public:
    InputError(size_t number, const string &why) : runtime_error("line " + to_string(number) + ": " + why) {}
};

static void
answerAll(const Options &options, const Engine &engine)
{
    Worker worker(options, engine);
    string text;
    for (size_t number = 1; getline(cin, text); number++) {
        string answer;
        try {
            answer = worker.answer(text);
        } catch (const exception &e) {
            throw InputError(number, e.what());
        }
        print(answer_file, answer);
    }
}

static double
cpuMicroseconds()
{
    timespec time;
    clock_gettime(CLOCK_THREAD_CPUTIME_ID, &time);
    return time.tv_sec * 1e6 + time.tv_nsec / 1e3;
}

static void
bench(const Options &options, const Engine &engine)
{
    vector<Line> lines;
    string text;
    while (getline(cin, text)) {
        try {
            lines.push_back(readLine(text, options, engine));
        } catch (const exception &e) {
            throw InputError(lines.size() + 1, e.what());
        }
    }
    if (lines.empty()) throw runtime_error("there are no lines to measure");

    vector<float> times;
    times.reserve(lines.size() * options.bench);
    double sum = 0;
    for (uint64_t pass = 0; pass < options.bench; pass++) {
        for (const Line &line : lines) {
            double start = cpuMicroseconds();
            line.content->run();
            double time = cpuMicroseconds() - start;
            sum += time;
            times.push_back(time);
        }
    }
    auto p99 = times.begin() + (times.size() - 1) * 99 / 100;
    nth_element(times.begin(), p99, times.end());
    rusage usage;
    getrusage(RUSAGE_SELF, &usage);
    print(
        answer_file,
        "{\"lines\":" + to_string(lines.size()) + ",\"passes\":" + to_string(options.bench) +
        ",\"cpu_us\":" + jsonNumber(sum / times.size()) + ",\"p99_us\":" + jsonNumber(*p99) +
        ",\"peak_kib\":" + to_string(usage.ru_maxrss) + "}\n"
    );
}

static int
run(const Options &options)
{
    const string data = readFile(options.data + "/waap.data");
    PrivateFolder folder(data);

    // Lives until the process ends: the engine has objects that need it until then.
    static Surroundings *surroundings = new Surroundings();
    (void)surroundings;
    // The same debug settings as in the agent.
    Debug::preload();

    Engine engine;
    engine.signatures = make_shared<Signatures>(folder.path());
    if (engine.signatures->fail()) throw runtime_error("the engine cannot read waap.data");
    // no caches, so that each line is computed
    engine.state = make_shared<WaapAssetState>(engine.signatures, folder.path(), nullptr, 0, 0, 0);
    setSignatures(engine.signatures.get());

    if (!runSelfTest(engine.state)) {
        complain("the self-test failed");
        return exit_self_test;
    }

    print(answer_file, headerLine(options, data));
    if (options.bench > 0) {
        bench(options, engine);
    } else {
        answerAll(options, engine);
    }
    if (cin.bad()) throw runtime_error("reading failed");
    return 0;
}

int
main(int argc, char **argv)
{
    if (!takeOverOutputs()) return exit_failure;
    ios::sync_with_stdio(false);
    cin.tie(nullptr);
    int result;
    try {
        result = run(parseOptions(argc, argv));
    } catch (const exception &e) {
        fflush(answer_file);
        complain(e.what());
        result = exit_failure;
    }
    if (fflush(answer_file) != 0 || ferror(answer_file)) {
        complain("writing failed");
        result = exit_failure;
    }
    // No destructors: those of the engine are not made for a process that ends like this.
    _exit(result);
}
