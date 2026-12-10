#ifndef CMDLINE_PARSER_H
#define CMDLINE_PARSER_H

#include "strategy.h"
#include <string>
#include <vector>

struct PresetInfo {
    std::string name;
    std::string cmdline;
};

struct ProfileDoc {
    std::string name;
    std::string cmdline;
    std::string hostlist;
    std::string ip_ranges;
};

class CmdlineParser {
public:
    static const std::vector<PresetInfo>& presets();
    static const std::vector<PresetInfo>& autoTestCandidates();
    static strategy_t presetStrategy(int index);
    static std::string presetCmdline(int index);

    static bool isValidFakeHost(const std::string &h);
    static int foolingModeFromFlags(fooling_flags_t flags);
    static fooling_flags_t flagsFromFoolingMode(int mode, fooling_flags_t fallback);

    static bool parse(const std::string &cmdline, strategy_t *out, std::string *outError = nullptr);
    static std::string format(const strategy_t &s);
};

#endif // CMDLINE_PARSER_H
