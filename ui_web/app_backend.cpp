#include "app_backend.h"
#include "logger.h"
#include "../third_party/json/json.hpp"

#include <shlobj.h>
#include <shellapi.h>
#include <commdlg.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <random>
#include <set>
#include <sstream>

using json = nlohmann::json;

namespace {
std::mutex g_backendLogMutex;
AppBackend *g_backendLogTarget = nullptr;
std::function<void(int, const std::string&)> g_backendLogBridge;

void coreLogTrampoline(log_level_t level, const char *message) {
    std::lock_guard<std::mutex> lk(g_backendLogMutex);
    if (g_backendLogBridge && message) {
        g_backendLogBridge(static_cast<int>(level), std::string(message));
    }
}

std::string nowHms() {
    SYSTEMTIME st;
    GetLocalTime(&st);
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%02u:%02u:%02u", st.wHour, st.wMinute, st.wSecond);
    return buf;
}

std::string trimStr(const std::string &s) {
    size_t b = 0;
    while (b < s.size() && std::isspace(static_cast<unsigned char>(s[b]))) b++;
    size_t e = s.size();
    while (e > b && std::isspace(static_cast<unsigned char>(s[e - 1]))) e--;
    return s.substr(b, e - b);
}

std::string lowerStr(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool isIpv4OrCidr(const std::string &tok) {
    if (tok.empty() || tok.size() > 18) return false;
    int dots = 0, slash = 0;
    for (char c : tok) {
        if (c == '.') dots++;
        else if (c == '/') slash++;
        else if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    }
    return dots == 3 && slash <= 1;
}

std::string cleanDomain(std::string tok) {
    tok = lowerStr(trimStr(tok));
    if (tok.rfind("https://", 0) == 0) tok = tok.substr(8);
    else if (tok.rfind("http://", 0) == 0) tok = tok.substr(7);
    size_t sl = tok.find('/');
    if (sl != std::string::npos) tok = tok.substr(0, sl);
    while (!tok.empty() && (tok.front() == '*' || tok.front() == '.')) tok.erase(tok.begin());
    while (!tok.empty() && tok.back() == '.') tok.pop_back();
    if (tok.empty() || tok.find('.') == std::string::npos ||
        tok.find(' ') != std::string::npos || tok.find('\t') != std::string::npos) {
        return {};
    }
    return tok;
}

std::string cleanProbeTarget(std::string tok) {
    tok = trimStr(tok);
    if (tok.size() >= 8 && lowerStr(tok.substr(0, 8)) == "https://") tok = tok.substr(8);
    else if (tok.size() >= 7 && lowerStr(tok.substr(0, 7)) == "http://") tok = tok.substr(7);
    size_t sl = tok.find('/');
    std::string host = (sl != std::string::npos) ? tok.substr(0, sl) : tok;
    std::string path = (sl != std::string::npos) ? tok.substr(sl) : "";
    host = cleanDomain(host);
    if (host.empty()) return {};
    if (path == "/") path.clear();
    return host + path;
}

std::string probeTargetHostOnly(const std::string &target) {
    size_t sl = target.find('/');
    return (sl != std::string::npos) ? target.substr(0, sl) : target;
}

const char *probeStatusCodeStr(probe_status_t st) {
    switch (st) {
        case PROBE_OK:            return "OK";
        case PROBE_ERR_DNS:       return "DNS";
        case PROBE_ERR_RST:       return "RST";
        case PROBE_ERR_TIMEOUT:   return "TIME";
        case PROBE_ERR_STALL_16K: return "16KB";
        case PROBE_ERR_REDIRECT:  return "RDIR";
        case PROBE_ERR_TLS:       return "TLS";
        default:                  return "ERR";
    }
}

std::string urlEncodeParam(const std::string &v) {
    static const char *hex = "0123456789ABCDEF";
    std::string out;
    out.reserve(v.size());
    for (unsigned char c : v) {
        if (std::isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            out.push_back(static_cast<char>(c));
        } else {
            out.push_back('%');
            out.push_back(hex[(c >> 4) & 0xF]);
            out.push_back(hex[c & 0xF]);
        }
    }
    return out;
}
} // namespace

std::string AppBackend::wideToUtf8(const std::wstring &w) {
    if (w.empty()) return {};
    int sz = WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), nullptr, 0, nullptr, nullptr);
    if (sz <= 0) return {};
    std::string out(static_cast<size_t>(sz), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.data(), static_cast<int>(w.size()), out.data(), sz, nullptr, nullptr);
    return out;
}

std::wstring AppBackend::utf8ToWide(const std::string &s) {
    if (s.empty()) return {};
    int sz = MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0);
    if (sz <= 0) return {};
    std::wstring out(static_cast<size_t>(sz), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), sz);
    return out;
}

std::wstring AppBackend::appDataDirW() {
    wchar_t overrideDir[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableW(L"BYPASSDPI_APPDATA_DIR", overrideDir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring dir(overrideDir, n);
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir;
    }
    wchar_t path[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, path))) {
        std::wstring dir = std::wstring(path) + L"\\BypassDPI";
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir;
    }
    return L".";
}

std::wstring AppBackend::listsDirW() {
    std::wstring dir = appDataDirW() + L"\\lists";
    CreateDirectoryW(dir.c_str(), nullptr);
    return dir;
}

std::wstring AppBackend::scriptsDirW() {
    wchar_t exe[MAX_PATH] = {0};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring exePath(exe);
    size_t pos = exePath.find_last_of(L"\\/");
    std::wstring exeDir = (pos != std::wstring::npos) ? exePath.substr(0, pos) : L".";
    std::wstring appScripts = exeDir + L"\\scripts";
    DWORD attr = GetFileAttributesW(appScripts.c_str());
    if (attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY)) {
        return appScripts;
    }
    CreateDirectoryW(appScripts.c_str(), nullptr);
    return appScripts;
}

bool AppBackend::atomicWriteFileUtf8(const std::wstring &path, const std::string &data) {
    size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        CreateDirectoryW(path.substr(0, slash).c_str(), nullptr);
    }
    std::wstring tmp = path + L".tmp";
    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    DWORD written = 0;
    BOOL ok = TRUE;
    if (!data.empty()) {
        ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &written, nullptr) &&
             written == static_cast<DWORD>(data.size());
    }
    FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

std::string AppBackend::readFileUtf8(const std::wstring &path) {
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart <= 0 || sz.QuadPart > 32LL * 1024 * 1024) {
        CloseHandle(h);
        return {};
    }
    std::string out(static_cast<size_t>(sz.QuadPart), '\0');
    DWORD rd = 0;
    if (!ReadFile(h, out.data(), static_cast<DWORD>(sz.QuadPart), &rd, nullptr)) {
        CloseHandle(h);
        return {};
    }
    CloseHandle(h);
    out.resize(rd);
    if (out.size() >= 3 && static_cast<unsigned char>(out[0]) == 0xEF &&
        static_cast<unsigned char>(out[1]) == 0xBB && static_cast<unsigned char>(out[2]) == 0xBF) {
        out.erase(0, 3);
    }
    return out;
}

int AppBackend::countNonEmptyLines(const std::wstring &path) {
    const std::string txt = readFileUtf8(path);
    int c = 0;
    std::istringstream iss(txt);
    std::string line;
    while (std::getline(iss, line)) {
        line = trimStr(line);
        if (!line.empty() && line[0] != '#') c++;
    }
    return c;
}

std::string AppBackend::generateRandomPassword() {
    static const char kChars[] = "abcdefghijkmnpqrstuvwxyz23456789";
    std::random_device rd;
    std::mt19937 gen(rd());
    std::uniform_int_distribution<size_t> dist(0, sizeof(kChars) - 2);
    std::string out;
    out.reserve(8);
    for (int i = 0; i < 8; ++i) out.push_back(kChars[dist(gen)]);
    return out;
}

void AppBackend::runHiddenProcess(const std::wstring &exe, const std::wstring &args, DWORD timeoutMs) {
    std::wstring cmdLine = L"\"" + exe + L"\" " + args;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (CreateProcessW(nullptr, cmdLine.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                       nullptr, nullptr, &si, &pi)) {
        WaitForSingleObject(pi.hProcess, timeoutMs);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
}

bool AppBackend::setWindowsAutostartTask(bool enable) {
    wchar_t exe[MAX_PATH] = {0};
    GetModuleFileNameW(nullptr, exe, MAX_PATH);
    std::wstring cmd;
    if (enable) {
        cmd = L"schtasks.exe /Create /TN BypassDPI_AutoStart /SC ONLOGON /RL HIGHEST /TR \"\\\"" +
              std::wstring(exe) + L"\\\" --minimized\" /F";
    } else {
        cmd = L"schtasks.exe /Delete /TN BypassDPI_AutoStart /F";
    }
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(nullptr, cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &si, &pi)) {
        return false;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, 5000);
    DWORD exitCode = 1;
    if (wait == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    return enable ? (exitCode == 0) : true;
}

AppBackend::AppBackend(EmitFn emitFn) : m_emitFn(std::move(emitFn)) {
    loadConfig();

    {
        std::lock_guard<std::mutex> lk(g_backendLogMutex);
        g_backendLogTarget = this;
        g_backendLogBridge = [this](int lvl, const std::string &m) { onEngineLog(lvl, m); };
    }
    logger_set_callback(coreLogTrampoline);

    /* Применяем списки и автозагрузку Lua-скрипта */
    {
        std::lock_guard<std::mutex> lk(m_cfgMutex);
        applyListsToCoreLocked();
        if (!m_cfg.active_lua_script.empty()) {
            std::wstring luaPath = utf8ToWide(m_cfg.active_lua_script);
            if (GetFileAttributesW(luaPath.c_str()) == INVALID_FILE_ATTRIBUTES) {
                luaPath = scriptsDirW() + L"\\" + utf8ToWide(m_cfg.active_lua_script);
            }
            if (GetFileAttributesW(luaPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
                char errBuf[256] = {0};
                engine_lua_load_file(wideToUtf8(luaPath).c_str(), errBuf, sizeof(errBuf));
            }
        }
    }

    m_engineThread = std::thread([this]() {
        while (true) {
            std::function<void()> task;
            {
                std::unique_lock<std::mutex> lk(m_qMutex);
                m_qCv.wait(lk, [this]() { return m_shuttingDown.load() || !m_engineQueue.empty(); });
                if (m_shuttingDown.load() && m_engineQueue.empty()) break;
                task = std::move(m_engineQueue.front());
                m_engineQueue.pop_front();
            }
            if (task) task();
        }
    });
}

AppBackend::~AppBackend() {
    m_shuttingDown.store(true);
    m_autoTestCancel.store(true);

    {
        std::lock_guard<std::mutex> lk(g_backendLogMutex);
        if (g_backendLogTarget == this) {
            g_backendLogTarget = nullptr;
            g_backendLogBridge = nullptr;
        }
    }
    logger_set_callback(nullptr);

    {
        std::lock_guard<std::mutex> lk(m_qMutex);
        m_engineQueue.clear();
    }
    m_qCv.notify_all();
    if (m_engineThread.joinable()) m_engineThread.join();

    {
        std::lock_guard<std::mutex> lk(m_autoTestThreadMutex);
        if (m_autoTestThread.joinable()) m_autoTestThread.join();
    }

    engine_stop();
    if (engine_tg_proxy_is_running()) {
        engine_tg_proxy_stop();
    }
    engine_lua_unload();

    std::vector<BgTask> toJoin;
    {
        std::lock_guard<std::mutex> lk(m_bgMutex);
        toJoin.swap(m_bgThreads);
    }
    for (auto &t : toJoin) {
        if (t.th.joinable()) t.th.join();
    }
}

void AppBackend::spawnBg(std::function<void()> fn) {
    std::lock_guard<std::mutex> lk(m_bgMutex);
    reapFinishedBgLocked();
    auto doneFlag = std::make_shared<std::atomic<bool>>(false);
    BgTask task;
    task.done = doneFlag;
    task.th = std::thread([this, doneFlag, fn = std::move(fn)]() {
        if (!m_shuttingDown.load()) fn();
        doneFlag->store(true, std::memory_order_release);
    });
    m_bgThreads.push_back(std::move(task));
}

void AppBackend::reapFinishedBgLocked() {
    /* Join and erase finished worker threads so handles never accumulate */
    for (auto it = m_bgThreads.begin(); it != m_bgThreads.end(); ) {
        if (it->done && it->done->load(std::memory_order_acquire)) {
            if (it->th.joinable()) it->th.join();
            it = m_bgThreads.erase(it);
        } else {
            ++it;
        }
    }
}

void AppBackend::enqueueEngineTask(std::function<void()> fn) {
    if (m_shuttingDown.load()) return;
    {
        std::lock_guard<std::mutex> lk(m_qMutex);
        m_engineQueue.push_back(std::move(fn));
    }
    m_qCv.notify_one();
}

void AppBackend::emitJson(const std::string &payload) {
    if (m_shuttingDown.load() || !m_emitFn) return;
    m_emitFn(payload);
}

void AppBackend::onEngineLog(int level, const std::string &msg) {
    LogEntry entry{ level, nowHms(), msg };
    std::lock_guard<std::mutex> lk(m_logMutex);
    m_recentLogs.push_back(entry);
    if (m_recentLogs.size() > 250) m_recentLogs.pop_front();
    if (m_pendingLogs.size() >= 400) {
        m_droppedLogs++;
    } else {
        m_pendingLogs.push_back(std::move(entry));
    }
}

void AppBackend::flushLogs() {
    std::vector<LogEntry> batch;
    int dropped = 0;
    {
        std::lock_guard<std::mutex> lk(m_logMutex);
        if (m_pendingLogs.empty() && m_droppedLogs == 0) return;
        batch.swap(m_pendingLogs);
        dropped = m_droppedLogs;
        m_droppedLogs = 0;
    }
    json arr = json::array();
    for (const auto &e : batch) {
        arr.push_back({ {"level", e.level}, {"time", e.time}, {"msg", e.msg} });
    }
    if (dropped > 0) {
        arr.push_back({ {"level", 3}, {"time", nowHms()},
                        {"msg", "Log flood guard: " + std::to_string(dropped) + " messages coalesced"} });
    }
    emitJson(json({ {"type", "logs"}, {"items", arr} }).dump());
}

void AppBackend::loadConfig() {
    std::lock_guard<std::mutex> lk(m_cfgMutex);
    m_cfg.hostlist = engine_get_default_hostlist();
    m_cfg.ip_ranges = engine_get_default_ip_ranges();
    m_cfg.tg_lan_pass = generateRandomPassword();
    m_cfg.autotest_hosts = "www.youtube.com, i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg, discord.com, gateway.discord.gg, x.com, instagram.com, roblox.com, rutracker.org, soundcloud.com, twitch.tv, chatgpt.com, open.spotify.com";

    const std::string raw = readFileUtf8(appDataDirW() + L"\\config.json");
    if (!raw.empty()) {
        try {
            json j = json::parse(raw);
            if (j.contains("lang")) m_cfg.lang = j["lang"].get<std::string>();
            if (j.contains("theme")) {
                std::string th = j["theme"].get<std::string>();
                if (th == "obsidian" || th == "light" || th == "purple" ||
                    th == "anime" || th == "cyber" || th == "ocean") {
                    m_cfg.theme = th;
                }
            }
            if (j.contains("pro_mode")) m_cfg.pro_mode = j["pro_mode"].get<bool>();
            if (j.contains("close_to_tray")) m_cfg.close_to_tray = j["close_to_tray"].get<bool>();
            if (j.contains("windows_autostart")) m_cfg.windows_autostart = j["windows_autostart"].get<bool>();
            if (j.contains("active_preset")) m_cfg.active_preset = j["active_preset"].get<int>();
            if (j.contains("custom_cmdline")) m_cfg.custom_cmdline = j["custom_cmdline"].get<std::string>();
            if (j.contains("fake_ttl")) m_cfg.fake_ttl = j["fake_ttl"].get<int>();
            if (j.contains("auto_ttl_delta")) m_cfg.auto_ttl_delta = j["auto_ttl_delta"].get<int>();
            if (j.contains("split_pos")) m_cfg.split_pos = j["split_pos"].get<int>();
            if (j.contains("repeats")) m_cfg.repeats = j["repeats"].get<int>();
            if (j.contains("fragment_count")) m_cfg.fragment_count = j["fragment_count"].get<int>();
            if (j.contains("fooling_mode")) m_cfg.fooling_mode = j["fooling_mode"].get<int>();
            if (j.contains("quic_mode")) m_cfg.quic_mode = j["quic_mode"].get<int>();
            if (j.contains("all_domains")) m_cfg.all_domains = j["all_domains"].get<bool>();
            if (j.contains("syndata_on_syn")) m_cfg.syndata_on_syn = j["syndata_on_syn"].get<bool>();
            if (j.contains("seqovl")) m_cfg.seqovl = j["seqovl"].get<int>();
            if (j.contains("wssize")) m_cfg.wssize = j["wssize"].get<int>();
            if (j.contains("udplen_inc")) m_cfg.udplen_inc = j["udplen_inc"].get<int>();
            if (j.contains("wgobfs")) m_cfg.wgobfs = j["wgobfs"].get<bool>();
            if (j.contains("auto_circular")) m_cfg.auto_circular = j["auto_circular"].get<bool>();
            if (j.contains("smart_tls_fake")) m_cfg.smart_tls_fake = j["smart_tls_fake"].get<bool>();
            if (j.contains("fake_host")) m_cfg.fake_host = j["fake_host"].get<std::string>();
            if (j.contains("active_lua_script")) m_cfg.active_lua_script = j["active_lua_script"].get<std::string>();
            if (j.contains("hostlist") && !j["hostlist"].get<std::string>().empty())
                m_cfg.hostlist = j["hostlist"].get<std::string>();
            if (j.contains("ip_ranges") && !j["ip_ranges"].get<std::string>().empty())
                m_cfg.ip_ranges = j["ip_ranges"].get<std::string>();
            if (j.contains("tg_auto_start")) m_cfg.tg_auto_start = j["tg_auto_start"].get<bool>();
            if (j.contains("tg_port")) m_cfg.tg_port = std::clamp(j["tg_port"].get<int>(), 1024, 65535);
            if (j.contains("tg_allow_lan")) m_cfg.tg_allow_lan = j["tg_allow_lan"].get<bool>();
            if (j.contains("tg_lan_pass") && !j["tg_lan_pass"].get<std::string>().empty())
                m_cfg.tg_lan_pass = j["tg_lan_pass"].get<std::string>();
            if (j.contains("tg_custom_domain")) m_cfg.tg_custom_domain = j["tg_custom_domain"].get<std::string>();
            if (j.contains("autotest_suite")) m_cfg.autotest_suite = j["autotest_suite"].get<int>();
            if (j.contains("autotest_hosts") && !j["autotest_hosts"].get<std::string>().empty())
                m_cfg.autotest_hosts = j["autotest_hosts"].get<std::string>();
        } catch (...) {
        }
    }
    syncStrategyFromConfigLocked();
}

void AppBackend::saveConfigLocked() {
    json j = {
        {"lang", m_cfg.lang},
        {"theme", m_cfg.theme},
        {"pro_mode", m_cfg.pro_mode},
        {"close_to_tray", m_cfg.close_to_tray},
        {"windows_autostart", m_cfg.windows_autostart},
        {"active_preset", m_cfg.active_preset},
        {"custom_cmdline", m_cfg.custom_cmdline},
        {"fake_ttl", m_cfg.fake_ttl},
        {"auto_ttl_delta", m_cfg.auto_ttl_delta},
        {"split_pos", m_cfg.split_pos},
        {"repeats", m_cfg.repeats},
        {"fragment_count", m_cfg.fragment_count},
        {"fooling_mode", m_cfg.fooling_mode},
        {"quic_mode", m_cfg.quic_mode},
        {"all_domains", m_cfg.all_domains},
        {"syndata_on_syn", m_cfg.syndata_on_syn},
        {"seqovl", m_cfg.seqovl},
        {"wssize", m_cfg.wssize},
        {"udplen_inc", m_cfg.udplen_inc},
        {"wgobfs", m_cfg.wgobfs},
        {"auto_circular", m_cfg.auto_circular},
        {"smart_tls_fake", m_cfg.smart_tls_fake},
        {"fake_host", m_cfg.fake_host},
        {"active_lua_script", m_cfg.active_lua_script},
        {"hostlist", m_cfg.hostlist},
        {"ip_ranges", m_cfg.ip_ranges},
        {"tg_auto_start", m_cfg.tg_auto_start},
        {"tg_port", m_cfg.tg_port},
        {"tg_allow_lan", m_cfg.tg_allow_lan},
        {"tg_lan_pass", m_cfg.tg_lan_pass},
        {"tg_custom_domain", m_cfg.tg_custom_domain},
        {"autotest_suite", m_cfg.autotest_suite},
        {"autotest_hosts", m_cfg.autotest_hosts},
    };
    atomicWriteFileUtf8(appDataDirW() + L"\\config.json", j.dump(2));
}

void AppBackend::syncStrategyFromConfigLocked() {
    const int customIdx = static_cast<int>(CmdlineParser::presets().size());
    if (m_cfg.active_preset >= customIdx && !m_cfg.custom_cmdline.empty()) {
        strategy_t parsed{};
        if (CmdlineParser::parse(m_cfg.custom_cmdline, &parsed, nullptr)) {
            m_strategy = parsed;
            if (m_cfg.all_domains) m_strategy.all_domains = 1;
            return;
        }
    }
    m_cfg.active_preset = std::clamp(m_cfg.active_preset, 0, customIdx - 1);
    m_strategy = CmdlineParser::presetStrategy(m_cfg.active_preset);
    m_strategy.all_domains = m_cfg.all_domains ? 1 : 0;
}

void AppBackend::applyListsToCoreLocked() {
    if (m_autoTestRunning.load()) return;
    std::string hosts = trimStr(m_cfg.hostlist);
    std::string extraHosts = trimStr(readFileUtf8(listsDirW() + L"\\extra_domains.txt"));
    if (!extraHosts.empty()) hosts = hosts.empty() ? extraHosts : (hosts + "\n" + extraHosts);
    engine_set_hostlist(hosts.c_str());

    std::string ips = trimStr(m_cfg.ip_ranges);
    std::string extraIps = trimStr(readFileUtf8(listsDirW() + L"\\extra_ipranges.txt"));
    if (!extraIps.empty()) ips = ips.empty() ? extraIps : (ips + "\n" + extraIps);
    engine_set_ip_ranges(ips.c_str());
}

bool AppBackend::closeToTray() const {
    std::lock_guard<std::mutex> lk(m_cfgMutex);
    return m_cfg.close_to_tray;
}

bool AppBackend::windowsAutoStart() const {
    std::lock_guard<std::mutex> lk(m_cfgMutex);
    return m_cfg.windows_autostart;
}

std::string AppBackend::language() const {
    std::lock_guard<std::mutex> lk(m_cfgMutex);
    return m_cfg.lang;
}

std::string AppBackend::theme() const {
    std::lock_guard<std::mutex> lk(m_cfgMutex);
    return m_cfg.theme;
}

void AppBackend::pushFullState() {
    json presetsArr = json::array();
    for (const auto &p : CmdlineParser::presets()) {
        presetsArr.push_back({ {"name", p.name}, {"cmdline", p.cmdline} });
    }
    json candsArr = json::array();
    for (const auto &c : CmdlineParser::autoTestCandidates()) {
        candsArr.push_back({ {"name", c.name}, {"cmdline", c.cmdline} });
    }

    /* Сканируем scripts/*.lua */
    json scriptsArr = json::array();
    WIN32_FIND_DATAW fd{};
    std::wstring sdir = scriptsDirW();
    HANDLE hf = FindFirstFileW((sdir + L"\\*.lua").c_str(), &fd);
    if (hf != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
                std::wstring fname(fd.cFileName);
                scriptsArr.push_back({
                    {"name", wideToUtf8(fname)},
                    {"path", wideToUtf8(sdir + L"\\" + fname)}
                });
            }
        } while (FindNextFileW(hf, &fd));
        FindClose(hf);
    }

    char lanIpBuf[64] = {0};
    std::string lanIp = engine_get_local_lan_ip(lanIpBuf, sizeof(lanIpBuf)) ? std::string(lanIpBuf) : "127.0.0.1";

    json st;
    {
        std::lock_guard<std::mutex> lk(m_cfgMutex);
        int userDom = 0, userIp = 0;
        {
            std::istringstream iss(m_cfg.hostlist);
            std::string l;
            while (std::getline(iss, l)) { l = trimStr(l); if (!l.empty() && l[0] != '#') userDom++; }
        }
        {
            std::istringstream iss(m_cfg.ip_ranges);
            std::string l;
            while (std::getline(iss, l)) { l = trimStr(l); if (!l.empty() && l[0] != '#') userIp++; }
        }
        int extDom = countNonEmptyLines(listsDirW() + L"\\extra_domains.txt");
        int extIp  = countNonEmptyLines(listsDirW() + L"\\extra_ipranges.txt");

        std::string localTgUri = "tg://socks?server=127.0.0.1&port=" + std::to_string(m_cfg.tg_port);
        if (m_cfg.tg_allow_lan) {
            localTgUri += "&user=" + urlEncodeParam(m_cfg.tg_lan_user) +
                          "&pass=" + urlEncodeParam(m_cfg.tg_lan_pass);
        }
        std::string lanTgUri = "tg://socks?server=" + lanIp + "&port=" + std::to_string(m_cfg.tg_port) +
                               "&user=" + urlEncodeParam(m_cfg.tg_lan_user) +
                               "&pass=" + urlEncodeParam(m_cfg.tg_lan_pass);

        std::string luaCode;
        if (!m_cfg.active_lua_script.empty()) {
            std::wstring lp = utf8ToWide(m_cfg.active_lua_script);
            if (GetFileAttributesW(lp.c_str()) == INVALID_FILE_ATTRIBUTES) {
                lp = sdir + L"\\" + lp;
            }
            luaCode = readFileUtf8(lp);
        }

        st = {
            {"type", "init"},
            {"lang", m_cfg.lang},
            {"theme", m_cfg.theme},
            {"pro_mode", m_cfg.pro_mode},
            {"engine_running", engine_is_running() != 0},
            {"tg_running", m_tgRunning.load()},
            {"autotest_running", m_autoTestRunning.load()},
            {"lua_active", engine_lua_is_active() != 0},
            {"active_preset", m_cfg.active_preset},
            {"cmdline", CmdlineParser::format(m_strategy)},
            {"presets", presetsArr},
            {"candidates", candsArr},
            {"scripts", scriptsArr},
            {"active_lua_script", m_cfg.active_lua_script},
            {"lua_code", luaCode},
            {"cfg", {
                {"fake_ttl", m_cfg.fake_ttl},
                {"auto_ttl_delta", m_cfg.auto_ttl_delta},
                {"split_pos", m_cfg.split_pos},
                {"repeats", m_cfg.repeats},
                {"fragment_count", m_cfg.fragment_count},
                {"fooling_mode", m_cfg.fooling_mode},
                {"quic_mode", m_cfg.quic_mode},
                {"all_domains", m_cfg.all_domains},
                {"syndata_on_syn", m_cfg.syndata_on_syn},
                {"seqovl", m_cfg.seqovl},
                {"wssize", m_cfg.wssize},
                {"udplen_inc", m_cfg.udplen_inc},
                {"wgobfs", m_cfg.wgobfs},
                {"auto_circular", m_cfg.auto_circular},
                {"smart_tls_fake", m_cfg.smart_tls_fake},
                {"fake_host", m_cfg.fake_host},
                {"hostlist", m_cfg.hostlist},
                {"ip_ranges", m_cfg.ip_ranges},
                {"tg_port", m_cfg.tg_port},
                {"tg_allow_lan", m_cfg.tg_allow_lan},
                {"tg_lan_user", m_cfg.tg_lan_user},
                {"tg_lan_pass", m_cfg.tg_lan_pass},
                {"tg_custom_domain", m_cfg.tg_custom_domain},
                {"tg_lan_ip", lanIp},
                {"tg_local_uri", localTgUri},
                {"tg_lan_uri", lanTgUri},
                {"autotest_suite", m_cfg.autotest_suite},
                {"autotest_hosts", m_cfg.autotest_hosts},
            }},
            {"lists_summary", {
                {"user_domains", userDom},
                {"ext_domains", extDom},
                {"user_ips", userIp},
                {"ext_ips", extIp}
            }}
        };
    }

    emitJson(st.dump());

    /* Проигрываем накопленную историю логов при возврате из трея */
    json hist = json::array();
    {
        std::lock_guard<std::mutex> lk(m_logMutex);
        m_pendingLogs.clear();
        m_droppedLogs = 0;
        for (const auto &e : m_recentLogs) {
            hist.push_back({ {"level", e.level}, {"time", e.time}, {"msg", e.msg} });
        }
    }
    if (!hist.empty()) {
        emitJson(json({ {"type", "logs_replay"}, {"items", hist} }).dump());
    }
    pollTick();
}

void AppBackend::pollTick() {
    flushLogs();

    engine_stats_t est{};
    engine_get_stats(&est);
    tg_proxy_stats_t tst{};
    engine_tg_proxy_get_stats(&tst);
    bool tgNow = (tst.running != 0);
    if (tgNow != m_tgRunning.load()) {
        m_tgRunning.store(tgNow);
    }

    json msg = {
        {"type", "stats"},
        {"engine_running", engine_is_running() != 0},
        {"packets", est.packets_processed},
        {"modified", est.packets_modified},
        {"bytes", est.bytes_processed},
        {"quic_blocked", est.quic_packets_blocked},
        {"circular_learned", engine_circular_learned_count()},
        {"lua_active", engine_lua_is_active() != 0},
        {"tg", {
            {"running", tgNow},
            {"active", tst.active_conns},
            {"ws", tst.ws_conns},
            {"total", tst.total_conns},
            {"up", tst.bytes_up},
            {"down", tst.bytes_down},
            {"last_dc", tst.last_dc},
            {"port", tst.port}
        }}
    };
    emitJson(msg.dump());
}

void AppBackend::startBypass() {
    if (m_autoTestRunning.load() || m_engineOpInFlight.exchange(true)) return;
    enqueueEngineTask([this]() {
        strategy_t strat;
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            applyListsToCoreLocked();
            strat = m_strategy;
        }
        if (!engine_is_running()) {
            engine_result_t res = engine_start(&strat);
            if (res == ENGINE_ERR_NOT_ADMIN) {
                LOG_E("Запуск отклонён: запусти BypassDPI от имени Администратора");
            } else if (res == ENGINE_ERR_WINDIVERT_OPEN) {
                LOG_E("Ошибка открытия драйвера WinDivert");
            }
        }
        m_engineOpInFlight.store(false);
        bool run = (engine_is_running() != 0);
        emitJson(json({ {"type", "engine_state"}, {"running", run} }).dump());
        if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
    });
}

void AppBackend::stopBypass() {
    if (m_autoTestRunning.load() || m_engineOpInFlight.exchange(true)) return;
    enqueueEngineTask([this]() {
        engine_stop();
        m_engineOpInFlight.store(false);
        bool run = (engine_is_running() != 0);
        emitJson(json({ {"type", "engine_state"}, {"running", run} }).dump());
        if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
    });
}

void AppBackend::toggleBypass() {
    if (engine_is_running()) stopBypass();
    else startBypass();
}

void AppBackend::toggleTelegram() {
    if (m_tgRunning.load()) stopTelegramAsync(true);
    else startTelegramAsync(false);
}

void AppBackend::autoStartTelegramIfSaved() {
    bool should = false;
    {
        std::lock_guard<std::mutex> lk(m_cfgMutex);
        should = m_cfg.tg_auto_start;
    }
    if (should && !m_tgRunning.load()) {
        startTelegramAsync(true);
    }
}

void AppBackend::setAutoStart(bool enable) {
    spawnBg([this, enable]() {
        bool ok = setWindowsAutostartTask(enable);
        if (ok) {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            m_cfg.windows_autostart = enable;
            saveConfigLocked();
        }
        if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
    });
}

void AppBackend::setCloseToTray(bool enable) {
    std::lock_guard<std::mutex> lk(m_cfgMutex);
    m_cfg.close_to_tray = enable;
    saveConfigLocked();
}

void AppBackend::configureFirewallAsync(bool enable, int port) {
    spawnBg([this, enable, port]() {
        std::lock_guard<std::mutex> lk(m_fwMutex);
        runHiddenProcess(L"netsh.exe", L"advfirewall firewall delete rule name=\"BypassDPI Telegram Proxy\"", 5000);
        if (enable) {
            std::wstring add = L"advfirewall firewall add rule name=\"BypassDPI Telegram Proxy\" dir=in action=allow protocol=TCP localport=" +
                               std::to_wstring(port) + L" profile=private,domain";
            runHiddenProcess(L"netsh.exe", add, 5000);
        }
    });
}

void AppBackend::startTelegramAsync(bool silent, bool configureFw) {
    if (m_tgBusy.exchange(true)) return;
    spawnBg([this, silent, configureFw]() {
        int port; bool lan; std::string user, pass, custom;
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            port = m_cfg.tg_port;
            lan = m_cfg.tg_allow_lan;
            user = m_cfg.tg_lan_user;
            pass = m_cfg.tg_lan_pass;
            custom = trimStr(m_cfg.tg_custom_domain);
        }
        int rc = engine_tg_proxy_start(
            static_cast<uint16_t>(port),
            lan ? 1 : 0,
            lan ? user.c_str() : nullptr,
            lan ? pass.c_str() : nullptr,
            custom.empty() ? nullptr : custom.c_str()
        );
        m_tgBusy.store(false);
        if (rc == 0 || rc == -1) {
            m_tgRunning.store(true);
            if (lan && configureFw) configureFirewallAsync(true, port);
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.tg_auto_start = true;
                saveConfigLocked();
            }
            emitJson(json({ {"type", "tg_state"}, {"running", true}, {"error", ""} }).dump());
        } else {
            m_tgRunning.store(false);
            std::string err = (rc == -2)
                ? ("Port " + std::to_string(port) + " already in use")
                : ("Failed to start Telegram WS Proxy (code " + std::to_string(rc) + ")");
            if (!silent) {
                emitJson(json({ {"type", "tg_state"}, {"running", false}, {"error", err} }).dump());
            }
        }
        if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
    });
}

void AppBackend::stopTelegramAsync(bool clearAutoStart) {
    if (m_tgBusy.exchange(true)) return;
    spawnBg([this, clearAutoStart]() {
        engine_tg_proxy_stop();
        m_tgRunning.store(false);
        m_tgBusy.store(false);
        if (clearAutoStart) {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            m_cfg.tg_auto_start = false;
            saveConfigLocked();
        }
        emitJson(json({ {"type", "tg_state"}, {"running", false}, {"error", ""} }).dump());
        if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
    });
}

void AppBackend::runTelegramDcProbeAsync(const std::string &customDomain) {
    if (m_dcProbeRunning.exchange(true)) return;
    spawnBg([this, customDomain]() {
        tg_dc_probe_t probes[5]{};
        std::string c = trimStr(customDomain);
        int cnt = engine_tg_proxy_test_dcs(c.empty() ? nullptr : c.c_str(), 5000, probes, 5);
        json arr = json::array();
        for (int i = 0; i < cnt && i < 5; ++i) {
            arr.push_back({
                {"dc", probes[i].dc},
                {"ok", probes[i].ok != 0},
                {"ms", probes[i].latency_ms},
                {"fallback", probes[i].used_fallback}
            });
        }
        m_dcProbeRunning.store(false);
        emitJson(json({ {"type", "tg_dc_result"}, {"probes", arr} }).dump());
    });
}

void AppBackend::runDiagnosticsAsync() {
    if (m_diagRunning.exchange(true)) return;
    spawnBg([this]() {
        diagnostics_result_t res{};
        engine_run_diagnostics(&res);

        const char *hosts[] = { "discord.com", "gateway.discord.gg", "updates.discord.com", "www.youtube.com" };
        bool dnsSuspicious = false;
        std::string dnsSummary;
        for (int i = 0; i < 4; ++i) {
            if (m_shuttingDown.load()) { m_diagRunning.store(false); return; }
            char ip[64] = {0};
            if (i) dnsSummary += "  |  ";
            if (engine_resolve_host_ipv4(hosts[i], ip, sizeof(ip))) {
                std::string s(ip);
                bool fake = (s == "0.0.0.0" || s.rfind("127.", 0) == 0 || s.rfind("10.", 0) == 0 ||
                             s.rfind("192.168.", 0) == 0 || s.rfind("198.18.", 0) == 0 || s.rfind("198.19.", 0) == 0);
                if (fake) dnsSuspicious = true;
                dnsSummary += std::string(hosts[i]) + " -> " + s;
            } else {
                dnsSuspicious = true;
                dnsSummary += std::string(hosts[i]) + " -> FAILED";
            }
        }

        bool hostsSuspicious = false;
        json conflicts = json::array();
        std::string hostsTxt = readFileUtf8(L"C:\\Windows\\System32\\drivers\\etc\\hosts");
        std::istringstream iss(hostsTxt);
        std::string line;
        const char *watched[] = { "youtube.com", "googlevideo.com", "ytimg.com", "discord.com", "discordapp.com" };
        while (std::getline(iss, line)) {
            line = trimStr(line);
            if (line.empty() || line[0] == '#') continue;
            size_t hpos = line.find('#');
            if (hpos != std::string::npos) line = trimStr(line.substr(0, hpos));
            std::string lo = lowerStr(line);
            for (const char *w : watched) {
                if (lo.find(w) != std::string::npos) {
                    hostsSuspicious = true;
                    if (conflicts.size() < 5) conflicts.push_back(line);
                    break;
                }
            }
        }

        m_diagRunning.store(false);
        emitJson(json({
            {"type", "diag_result"},
            {"is_admin", res.is_admin != 0},
            {"windivert_ok", res.windivert_ok != 0},
            {"windivert_err", res.windivert_error_code},
            {"dns_suspicious", dnsSuspicious},
            {"dns_summary", dnsSummary},
            {"hosts_suspicious", hostsSuspicious},
            {"hosts_conflicts", conflicts}
        }).dump());
    });
}

void AppBackend::startOnlineListDownload(const std::string &sourceName, const std::string &url, bool isIpList) {
    if (m_downloadingList.exchange(true)) return;
    if (m_autoTestRunning.load()) { m_downloadingList.store(false); return; }

    emitJson(json({ {"type", "list_progress"}, {"busy", true}, {"source", sourceName} }).dump());
    spawnBg([this, sourceName, url, isIpList]() {
        char *buf = nullptr;
        size_t len = 0;
        int ok = engine_http_get_text(url.c_str(), 25000, &buf, &len);
        std::string errMsg;
        int added = 0, total = 0;

        if (ok && buf && len > 0) {
            std::string downloaded(buf, len);
            engine_free_buf(buf);
            buf = nullptr;

            std::wstring dest = listsDirW() + (isIpList ? L"\\extra_ipranges.txt" : L"\\extra_domains.txt");
            std::set<std::string> seen;
            std::vector<std::string> ordered;
            {
                std::istringstream iss(readFileUtf8(dest));
                std::string l;
                while (std::getline(iss, l)) {
                    l = trimStr(l);
                    if (!l.empty() && seen.insert(l).second) ordered.push_back(l);
                }
            }
            int before = static_cast<int>(ordered.size());

            std::istringstream diss(downloaded);
            std::string line;
            while (std::getline(diss, line)) {
                line = trimStr(line);
                if (line.empty() || line[0] == '#' || line.rfind("//", 0) == 0) continue;
                if (isIpList) {
                    std::string tok;
                    for (size_t i = 0; i <= line.size(); ++i) {
                        char c = (i < line.size()) ? line[i] : ' ';
                        if (c == ',' || c == ';' || std::isspace(static_cast<unsigned char>(c))) {
                            if (!tok.empty()) {
                                if (tok[0] == '#' || tok.rfind("//", 0) == 0) break;
                                if (isIpv4OrCidr(tok) && seen.insert(tok).second) ordered.push_back(tok);
                                tok.clear();
                            }
                        } else tok.push_back(c);
                    }
                } else {
                    std::string dom = cleanDomain(line);
                    if (!dom.empty() && seen.insert(dom).second) ordered.push_back(dom);
                }
            }
            added = static_cast<int>(ordered.size()) - before;
            total = static_cast<int>(ordered.size());

            if (total == 0) {
                errMsg = "No valid entries found in downloaded list.";
            } else {
                std::string joined;
                for (size_t i = 0; i < ordered.size(); ++i) {
                    if (i) joined += "\n";
                    joined += ordered[i];
                }
                if (!atomicWriteFileUtf8(dest, joined)) {
                    errMsg = "Failed to save list file to disk.";
                } else {
                    std::lock_guard<std::mutex> lk(m_cfgMutex);
                    applyListsToCoreLocked();
                }
            }
        } else {
            if (buf) engine_free_buf(buf);
            errMsg = "Download failed (check internet or enable bypass first).";
        }

        m_downloadingList.store(false);
        int extDom = countNonEmptyLines(listsDirW() + L"\\extra_domains.txt");
        int extIp  = countNonEmptyLines(listsDirW() + L"\\extra_ipranges.txt");
        emitJson(json({
            {"type", "list_done"},
            {"source", sourceName},
            {"is_ip", isIpList},
            {"added", added},
            {"total", total},
            {"ext_domains", extDom},
            {"ext_ips", extIp},
            {"error", errMsg}
        }).dump());
    });
}

void AppBackend::runAutoTest(std::vector<std::string> hosts, bool quickSetup, bool fastStop) {
    if (m_autoTestRunning.exchange(true)) return;
    m_autoTestCancel.store(false);
    emitJson(json({ {"type", "autotest_state"}, {"running", true} }).dump());
    if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);

    std::lock_guard<std::mutex> tlk(m_autoTestThreadMutex);
    if (m_autoTestThread.joinable()) m_autoTestThread.join();

    m_autoTestThread = std::thread([this, hosts = std::move(hosts), quickSetup, fastStop]() {
        const DWORD testStartTick = GetTickCount();

        /* Временно приостанавливаем пользовательский Lua-хук, чтобы не искажал замеры стратегий */
        struct LuaSuspendGuard {
            LuaSuspendGuard() { engine_lua_set_suspended(1); }
            ~LuaSuspendGuard() { engine_lua_set_suspended(0); }
        } luaGuard;

        /* Барьер: останавливаем движок перед тестом */
        if (engine_is_running()) {
            engine_stop();
            Sleep(60);
        }
        if (m_autoTestCancel.load() || m_shuttingDown.load()) {
            m_autoTestRunning.store(false);
            emitJson(json({ {"type", "autotest_done"}, {"cancelled", true}, {"quick", quickSetup}, {"best_row", -1} }).dump());
            if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
            return;
        }

        /* Мульти-проверка интернета (ya.ru, vk.com, example.com): не прерываем тест, если провайдер режет только example.com */
        static const char *kCanaries[3] = { "ya.ru", "vk.com", "example.com" };
        std::atomic<int> canaryOk{0};
        {
            std::vector<std::thread> cths;
            for (int i = 0; i < 3; ++i) {
                cths.emplace_back([&, i]() {
                    host_probe_result_t r{};
                    if (engine_test_host_https_ex(kCanaries[i], 2800, &r) && r.ok) {
                        canaryOk.fetch_add(1);
                    }
                });
            }
            for (auto &t : cths) t.join();
        }
        if (m_autoTestCancel.load() || m_shuttingDown.load()) {
            m_autoTestRunning.store(false);
            emitJson(json({ {"type", "autotest_done"}, {"cancelled", true}, {"quick", quickSetup}, {"best_row", -1} }).dump());
            if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
            return;
        }
        if (canaryOk.load() == 0) {
            m_autoTestRunning.store(false);
            emitJson(json({
                {"type", "autotest_aborted"},
                {"reason", "No internet connection (ya.ru, vk.com, example.com all failed) — check network/DNS/antivirus."}
            }).dump());
            if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
            return;
        }

        auto probeSubset = [&](const std::vector<size_t> &indices, int timeoutMs,
                               std::vector<host_probe_result_t> &outRes) {
            if (indices.empty()) return;
            std::atomic<size_t> nextPos{0};
            const size_t nThreads = std::min<size_t>(6, indices.size());
            std::vector<std::thread> workers;
            for (size_t w = 0; w < nThreads; ++w) {
                workers.emplace_back([&]() {
                    while (!m_autoTestCancel.load() && !m_shuttingDown.load()) {
                        size_t pos = nextPos.fetch_add(1);
                        if (pos >= indices.size()) break;
                        size_t idx = indices[pos];
                        host_probe_result_t r{};
                        engine_test_host_https_ex(hosts[idx].c_str(), timeoutMs, &r);
                        outRes[idx] = r;
                    }
                });
            }
            for (auto &t : workers) t.join();
        };

        /* Этап 1: Baseline без обхода — точно определяем заблокированные сайты и причины (DNS/RST/16KB/TIME) */
        std::vector<size_t> allIdx(hosts.size());
        for (size_t i = 0; i < hosts.size(); ++i) allIdx[i] = i;
        std::vector<host_probe_result_t> baseRes(hosts.size());
        probeSubset(allIdx, 3000, baseRes);
        if (m_autoTestCancel.load() || m_shuttingDown.load()) {
            m_autoTestRunning.store(false);
            emitJson(json({ {"type", "autotest_done"}, {"cancelled", true}, {"quick", quickSetup}, {"best_row", -1} }).dump());
            if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
            return;
        }

        int baseOpen = 0;
        int baseDnsErrs = 0;
        int baseStall16k = 0;
        std::vector<size_t> blockedIdx;
        std::vector<size_t> openIdx;
        json baseCells = json::array();
        json blockedFlags = json::array();

        for (size_t i = 0; i < hosts.size(); ++i) {
            const auto &r = baseRes[i];
            if (r.ok) {
                baseOpen++;
                openIdx.push_back(i);
                blockedFlags.push_back(false);
            } else {
                blockedIdx.push_back(i);
                blockedFlags.push_back(true);
                if (r.status == PROBE_ERR_DNS) baseDnsErrs++;
                if (r.status == PROBE_ERR_STALL_16K) baseStall16k++;
            }
            baseCells.push_back({
                {"host", hosts[i]},
                {"ok", r.ok != 0},
                {"ms", r.latency_ms},
                {"code", probeStatusCodeStr(r.status)},
                {"bytes", r.bytes_read}
            });
        }

        emitJson(json({
            {"type", "autotest_baseline"},
            {"open", baseOpen},
            {"total", static_cast<int>(hosts.size())},
            {"blocked_count", static_cast<int>(blockedIdx.size())},
            {"blocked_flags", blockedFlags},
            {"dns_warning", baseDnsErrs >= 2},
            {"stall16k_detected", baseStall16k >= 1},
            {"cells", baseCells}
        }).dump());

        /* Передаём в hostlist только чистые hostname (без /path) для точного SNI-матчинга */
        std::string testHl;
        for (size_t i = 0; i < hosts.size(); ++i) {
            if (i) testHl += "\n";
            testHl += probeTargetHostOnly(hosts[i]);
        }
        engine_set_hostlist(testHl.c_str());

        const auto &cands = CmdlineParser::autoTestCandidates();
        bool cancelled = false;
        bool earlyStopped = false;
        int bestRow = -1;
        int bestUnblocked = -1;
        int bestPassed = -1;
        double bestAvg = 999999.0;

        for (size_t p = 0; p < cands.size(); ++p) {
            if (m_autoTestCancel.load() || m_shuttingDown.load()) { cancelled = true; break; }
            emitJson(json({
                {"type", "autotest_row_start"},
                {"row", static_cast<int>(p)},
                {"name", cands[p].name},
                {"elapsed_sec", static_cast<int>((GetTickCount() - testStartTick) / 1000)}
            }).dump());

            strategy_t strat{};
            if (!CmdlineParser::parse(cands[p].cmdline, &strat, nullptr)) continue;
            engine_result_t sr = engine_start(&strat);
            if (sr != ENGINE_OK) {
                engine_stop();
                {
                    std::lock_guard<std::mutex> lk(m_cfgMutex);
                    m_autoTestRunning.store(false);
                    applyListsToCoreLocked();
                }
                emitJson(json({
                    {"type", "autotest_aborted"},
                    {"reason", sr == ENGINE_ERR_NOT_ADMIN
                        ? "Administrator privileges required (run as Administrator)."
                        : "Failed to open WinDivert driver."}
                }).dump());
                if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
                return;
            }
            Sleep(110);

            std::vector<host_probe_result_t> results(hosts.size());
            std::vector<bool> tested(hosts.size(), false);
            bool skippedOpen = false;

            /* Этап 2A: СНАЧАЛА проверяем именно заблокированные сайты! */
            if (!blockedIdx.empty()) {
                probeSubset(blockedIdx, 3500, results);
                for (size_t idx : blockedIdx) tested[idx] = true;
            }

            int unblocked = 0;
            for (size_t idx : blockedIdx) {
                if (results[idx].ok) unblocked++;
            }

            /* Умное ускорение: если заблокированных >= 2 и стратегия не пробила НИ ОДНОГО — пропускаем открытые! */
            if (blockedIdx.size() >= 2 && unblocked == 0) {
                skippedOpen = true;
            } else if (!openIdx.empty() && !m_autoTestCancel.load() && !m_shuttingDown.load()) {
                /* Этап 2B: проверяем уже открытые сайты, чтобы убедиться что стратегия ничего не сломала */
                probeSubset(openIdx, 3200, results);
                for (size_t idx : openIdx) tested[idx] = true;
            }

            engine_stop();

            int passed = 0;
            double totalMs = 0.0;
            json hostCells = json::array();
            for (size_t i = 0; i < hosts.size(); ++i) {
                if (!tested[i]) {
                    hostCells.push_back({ {"host", hosts[i]}, {"ok", false}, {"ms", 0}, {"code", "SKIP"}, {"skipped", true} });
                } else {
                    if (results[i].ok) { passed++; totalMs += results[i].latency_ms; }
                    hostCells.push_back({
                        {"host", hosts[i]},
                        {"ok", results[i].ok != 0},
                        {"ms", results[i].latency_ms},
                        {"code", probeStatusCodeStr(results[i].status)},
                        {"skipped", false}
                    });
                }
            }
            double avgMs = passed > 0 ? (totalMs / passed) : 9999.0;

            /* Честный рейтинг: 1) больше разблокированных сайтов, 2) больше всего открытых (без регрессий), 3) ниже пинг */
            bool isBetter = false;
            if (passed > 0) {
                if (bestRow < 0) {
                    isBetter = true;
                } else if (unblocked != bestUnblocked) {
                    isBetter = (unblocked > bestUnblocked);
                } else if (passed != bestPassed) {
                    isBetter = (passed > bestPassed);
                } else {
                    isBetter = (avgMs < bestAvg);
                }
            }
            if (isBetter) {
                bestRow = static_cast<int>(p);
                bestUnblocked = unblocked;
                bestPassed = passed;
                bestAvg = avgMs;
            }

            emitJson(json({
                {"type", "autotest_row_done"},
                {"row", static_cast<int>(p)},
                {"passed", passed},
                {"total", static_cast<int>(hosts.size())},
                {"unblocked", unblocked},
                {"blocked_total", static_cast<int>(blockedIdx.size())},
                {"avg_ms", static_cast<int>(avgMs)},
                {"skipped_open", skippedOpen},
                {"best_row", bestRow},
                {"best_name", bestRow >= 0 ? cands[static_cast<size_t>(bestRow)].name : ""},
                {"best_unblocked", bestUnblocked},
                {"best_passed", bestPassed},
                {"elapsed_sec", static_cast<int>((GetTickCount() - testStartTick) / 1000)},
                {"cells", hostCells}
            }).dump());

            if (m_autoTestCancel.load() || m_shuttingDown.load()) { cancelled = true; break; }

            /* Быстрый стоп при 100% пробитии всех заблокированных + всех открытых сайтов */
            if ((fastStop || quickSetup) && !blockedIdx.empty() &&
                unblocked == static_cast<int>(blockedIdx.size()) &&
                passed == static_cast<int>(hosts.size()) && avgMs < 1500.0) {
                earlyStopped = true;
                break;
            }
            Sleep(35);
        }

        m_autoTestRunning.store(false);
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            applyListsToCoreLocked();
        }

        if (quickSetup && !cancelled && bestRow >= 0 && bestRow < static_cast<int>(cands.size())) {
            const std::string bestCmd = cands[static_cast<size_t>(bestRow)].cmdline;
            strategy_t parsed{};
            if (CmdlineParser::parse(bestCmd, &parsed, nullptr)) {
                {
                    std::lock_guard<std::mutex> lk(m_cfgMutex);
                    /* Сохраняем пользовательскую галочку all_domains! */
                    parsed.all_domains = m_cfg.all_domains ? 1 : 0;
                    m_cfg.active_preset = static_cast<int>(CmdlineParser::presets().size());
                    m_cfg.custom_cmdline = CmdlineParser::format(parsed);
                    m_strategy = parsed;
                    saveConfigLocked();
                }
                startBypass();
            }
        }

        emitJson(json({
            {"type", "autotest_done"},
            {"cancelled", cancelled},
            {"early_stopped", earlyStopped},
            {"quick", quickSetup},
            {"best_row", bestRow},
            {"best_unblocked", bestUnblocked},
            {"blocked_total", static_cast<int>(blockedIdx.size())},
            {"best_passed", bestPassed},
            {"best_total", static_cast<int>(hosts.size())},
            {"best_name", bestRow >= 0 ? cands[static_cast<size_t>(bestRow)].name : ""},
            {"dns_warning", baseDnsErrs >= 2},
            {"stall16k_detected", baseStall16k >= 1},
            {"all_open_baseline", blockedIdx.empty()},
            {"elapsed_sec", static_cast<int>((GetTickCount() - testStartTick) / 1000)}
        }).dump());
        if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
    });
}

void AppBackend::handleMessage(const std::string &jsonText) {
    try {
        json j = json::parse(jsonText);
        const std::string cmd = j.value("cmd", "");

        if (cmd == "ready") {
            pushFullState();
        } else if (cmd == "win_drag") {
            if (m_hwnd) {
                PostMessageW(m_hwnd, WM_APP + 5, 0, 0);
            }
        } else if (cmd == "win_min") {
            if (m_hwnd) ShowWindow(m_hwnd, SW_MINIMIZE);
        } else if (cmd == "win_max") {
            if (m_hwnd) ShowWindow(m_hwnd, IsZoomed(m_hwnd) ? SW_RESTORE : SW_MAXIMIZE);
        } else if (cmd == "win_tray") {
            if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 3, 0, 0);
        } else if (cmd == "win_close") {
            if (m_hwnd) PostMessageW(m_hwnd, WM_CLOSE, 0, 0);
        } else if (cmd == "set_lang") {
            std::string l = j.value("lang", "ru");
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.lang = (l == "en") ? "en" : "ru";
                saveConfigLocked();
            }
            if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
        } else if (cmd == "set_theme") {
            std::string th = j.value("theme", "obsidian");
            if (th == "obsidian" || th == "light" || th == "purple" ||
                th == "anime" || th == "cyber" || th == "ocean") {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.theme = th;
                saveConfigLocked();
            }
            if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 6, 0, 0);
        } else if (cmd == "set_pro_mode") {
            bool pro = j.value("pro", false);
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            m_cfg.pro_mode = pro;
            saveConfigLocked();
        } else if (cmd == "toggle_bypass") {
            toggleBypass();
        } else if (cmd == "set_preset") {
            if (m_autoTestRunning.load()) return;
            int idx = j.value("index", 8);
            bool needRestart = false;
            std::string newCmd;
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                const int customIdx = static_cast<int>(CmdlineParser::presets().size());
                if (idx >= 0 && idx < customIdx) {
                    strategy_t prev = m_strategy;
                    m_cfg.active_preset = idx;
                    m_strategy = CmdlineParser::presetStrategy(idx);
                    m_strategy.all_domains = m_cfg.all_domains ? 1 : 0;
                    m_cfg.fake_ttl = m_strategy.fake_ttl;
                    m_cfg.auto_ttl_delta = m_strategy.autottl_delta;
                    m_cfg.split_pos = static_cast<int>(m_strategy.split_pos);
                    m_cfg.repeats = m_strategy.repeats;
                    m_cfg.fragment_count = m_strategy.fragment_count;
                    m_cfg.fooling_mode = CmdlineParser::foolingModeFromFlags(m_strategy.fooling);
                    m_cfg.quic_mode = static_cast<int>(m_strategy.quic_mode);
                    m_cfg.syndata_on_syn = m_strategy.syndata_on_syn != 0;
                    m_cfg.seqovl = m_strategy.seqovl;
                    m_cfg.wssize = m_strategy.wssize;
                    m_cfg.udplen_inc = m_strategy.udplen_inc;
                    m_cfg.wgobfs = m_strategy.wgobfs != 0;
                    m_cfg.auto_circular = m_strategy.auto_circular != 0;
                    m_cfg.smart_tls_fake = m_strategy.tls_mod != 0;
                    m_cfg.fake_host = m_strategy.fake_host;
                    saveConfigLocked();
                    newCmd = CmdlineParser::format(m_strategy);
                    needRestart = engine_is_running() && (std::memcmp(&prev, &m_strategy, sizeof(strategy_t)) != 0);
                }
            }
            pushFullState();
            if (needRestart) {
                enqueueEngineTask([this]() {
                    strategy_t s; { std::lock_guard<std::mutex> lk(m_cfgMutex); s = m_strategy; }
                    engine_stop();
                    engine_start(&s);
                    emitJson(json({ {"type", "engine_state"}, {"running", engine_is_running() != 0} }).dump());
                });
            }
        } else if (cmd == "apply_cmdline") {
            if (m_autoTestRunning.load()) return;
            std::string line = j.value("cmdline", "");
            bool autoStart = j.value("start", false);
            bool preserveAllDom = j.value("preserve_all_domains", false);
            strategy_t parsed{};
            std::string err;
            if (!CmdlineParser::parse(line, &parsed, &err)) {
                emitJson(json({ {"type", "toast"}, {"level", "error"}, {"msg", err} }).dump());
                return;
            }
            bool wasRunning = engine_is_running() != 0;
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                if (preserveAllDom && m_cfg.all_domains) parsed.all_domains = 1;
                m_cfg.active_preset = static_cast<int>(CmdlineParser::presets().size());
                m_cfg.custom_cmdline = CmdlineParser::format(parsed);
                m_strategy = parsed;
                m_cfg.fake_ttl = parsed.fake_ttl;
                m_cfg.auto_ttl_delta = parsed.autottl_delta;
                m_cfg.split_pos = static_cast<int>(parsed.split_pos);
                m_cfg.repeats = parsed.repeats;
                m_cfg.fragment_count = parsed.fragment_count;
                m_cfg.fooling_mode = CmdlineParser::foolingModeFromFlags(parsed.fooling);
                m_cfg.quic_mode = static_cast<int>(parsed.quic_mode);
                m_cfg.all_domains = parsed.all_domains != 0;
                m_cfg.syndata_on_syn = parsed.syndata_on_syn != 0;
                m_cfg.seqovl = parsed.seqovl;
                m_cfg.wssize = parsed.wssize;
                m_cfg.udplen_inc = parsed.udplen_inc;
                m_cfg.wgobfs = parsed.wgobfs != 0;
                m_cfg.auto_circular = parsed.auto_circular != 0;
                m_cfg.smart_tls_fake = parsed.tls_mod != 0;
                m_cfg.fake_host = parsed.fake_host;
                saveConfigLocked();
            }
            pushFullState();
            if (wasRunning || autoStart) {
                enqueueEngineTask([this]() {
                    strategy_t s; { std::lock_guard<std::mutex> lk(m_cfgMutex); applyListsToCoreLocked(); s = m_strategy; }
                    if (engine_is_running()) engine_stop();
                    engine_start(&s);
                    emitJson(json({ {"type", "engine_state"}, {"running", engine_is_running() != 0} }).dump());
                    if (m_hwnd) PostMessageW(m_hwnd, WM_APP + 2, 0, 0);
                });
            }
        } else if (cmd == "set_all_domains") {
            if (m_autoTestRunning.load()) return;
            bool v = j.value("value", false);
            bool needRestart = false;
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.all_domains = v;
                m_strategy.all_domains = v ? 1 : 0;
                if (m_cfg.active_preset >= static_cast<int>(CmdlineParser::presets().size())) {
                    m_cfg.custom_cmdline = CmdlineParser::format(m_strategy);
                }
                saveConfigLocked();
                needRestart = engine_is_running() != 0;
            }
            pushFullState();
            if (needRestart) {
                enqueueEngineTask([this]() {
                    strategy_t s; { std::lock_guard<std::mutex> lk(m_cfgMutex); s = m_strategy; }
                    engine_stop(); engine_start(&s);
                });
            }
        } else if (cmd == "save_settings") {
            if (m_autoTestRunning.load()) return;
            bool needRestart = false;
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                strategy_t prev = m_strategy;
                m_cfg.fake_ttl = std::clamp(j.value("fake_ttl", m_cfg.fake_ttl), 1, 255);
                m_cfg.auto_ttl_delta = std::clamp(j.value("auto_ttl_delta", m_cfg.auto_ttl_delta), 0, 30);
                m_cfg.split_pos = std::clamp(j.value("split_pos", m_cfg.split_pos), 0, 4096);
                m_cfg.repeats = std::clamp(j.value("repeats", m_cfg.repeats), 1, 20);
                m_cfg.fragment_count = std::clamp(j.value("fragment_count", m_cfg.fragment_count), 2, 64);
                m_cfg.seqovl = std::clamp(j.value("seqovl", m_cfg.seqovl), 0, 652);
                m_cfg.wssize = std::clamp(j.value("wssize", m_cfg.wssize), 0, 65535);
                m_cfg.udplen_inc = std::clamp(j.value("udplen_inc", m_cfg.udplen_inc), 0, 64);
                m_cfg.fooling_mode = std::clamp(j.value("fooling_mode", m_cfg.fooling_mode), 0, 8);
                m_cfg.quic_mode = std::clamp(j.value("quic_mode", m_cfg.quic_mode), 0, 2);
                m_cfg.all_domains = j.value("all_domains", m_cfg.all_domains);
                m_cfg.syndata_on_syn = j.value("syndata_on_syn", m_cfg.syndata_on_syn);
                m_cfg.smart_tls_fake = j.value("smart_tls_fake", m_cfg.smart_tls_fake);
                m_cfg.auto_circular = j.value("auto_circular", m_cfg.auto_circular);
                m_cfg.wgobfs = j.value("wgobfs", m_cfg.wgobfs);
                std::string fh = trimStr(j.value("fake_host", m_cfg.fake_host));
                if (fh.empty() || CmdlineParser::isValidFakeHost(fh)) m_cfg.fake_host = fh;
                if (j.contains("hostlist")) m_cfg.hostlist = j["hostlist"].get<std::string>();
                if (j.contains("ip_ranges")) m_cfg.ip_ranges = j["ip_ranges"].get<std::string>();

                m_strategy.fake_ttl = static_cast<uint8_t>(m_cfg.fake_ttl);
                m_strategy.autottl_delta = static_cast<uint8_t>(m_cfg.auto_ttl_delta);
                if (m_strategy.autottl_min == 0 || m_strategy.autottl_max == 0) {
                    m_strategy.autottl_min = 3; m_strategy.autottl_max = 20;
                }
                m_strategy.split_pos = static_cast<uint32_t>(m_cfg.split_pos);
                m_strategy.repeats = static_cast<uint8_t>(m_cfg.repeats);
                m_strategy.fragment_count = static_cast<uint8_t>(m_cfg.fragment_count);
                m_strategy.seqovl = static_cast<uint16_t>(m_cfg.seqovl);
                m_strategy.wssize = static_cast<uint16_t>(m_cfg.wssize);
                m_strategy.udplen_inc = static_cast<uint8_t>(m_cfg.udplen_inc);
                m_strategy.fooling = CmdlineParser::flagsFromFoolingMode(m_cfg.fooling_mode, m_strategy.fooling);
                m_strategy.quic_mode = (m_cfg.quic_mode == 1) ? QUIC_BLOCK : (m_cfg.quic_mode == 2 ? QUIC_PASS : QUIC_FRAGMENT);
                m_strategy.all_domains = m_cfg.all_domains ? 1 : 0;
                m_strategy.syndata_on_syn = (m_cfg.syndata_on_syn || m_strategy.method == DESYNC_SYNDATA) ? 1 : 0;
                m_strategy.wgobfs = m_cfg.wgobfs ? 1 : 0;
                m_strategy.auto_circular = m_cfg.auto_circular ? 1 : 0;
                m_strategy.tls_mod = m_cfg.smart_tls_fake
                    ? (m_strategy.tls_mod ? m_strategy.tls_mod : static_cast<uint8_t>(TLS_MOD_RND | TLS_MOD_DUPSID | TLS_MOD_RNDSNI))
                    : 0;
                std::snprintf(m_strategy.fake_host, sizeof(m_strategy.fake_host), "%s", m_cfg.fake_host.c_str());

                applyListsToCoreLocked();
                saveConfigLocked();
                needRestart = engine_is_running() && (std::memcmp(&prev, &m_strategy, sizeof(strategy_t)) != 0);
            }
            pushFullState();
            emitJson(json({ {"type", "toast"}, {"level", "ok"}, {"msg", "saved"} }).dump());
            if (needRestart) {
                enqueueEngineTask([this]() {
                    strategy_t s; { std::lock_guard<std::mutex> lk(m_cfgMutex); s = m_strategy; }
                    engine_stop(); engine_start(&s);
                });
            }
        } else if (cmd == "reset_settings") {
            if (m_autoTestRunning.load()) return;
            bool wasRunning = engine_is_running() != 0;
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                std::string keepLang = m_cfg.lang;
                bool keepPro = m_cfg.pro_mode;
                std::string keepPass = m_cfg.tg_lan_pass;
                m_cfg = AppConfig{};
                m_cfg.lang = keepLang;
                m_cfg.pro_mode = keepPro;
                m_cfg.tg_lan_pass = keepPass;
                m_cfg.hostlist = engine_get_default_hostlist();
                m_cfg.ip_ranges = engine_get_default_ip_ranges();
                syncStrategyFromConfigLocked();
                engine_lua_unload();
                engine_circular_reset();
                applyListsToCoreLocked();
                saveConfigLocked();
            }
            pushFullState();
            if (wasRunning) {
                enqueueEngineTask([this]() {
                    strategy_t s; { std::lock_guard<std::mutex> lk(m_cfgMutex); s = m_strategy; }
                    engine_stop(); engine_start(&s);
                });
            }
        } else if (cmd == "lua_read") {
            std::string path = j.value("path", "");
            std::string code = path.empty() ? "" : readFileUtf8(utf8ToWide(path));
            if (path.empty()) {
                engine_lua_unload();
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.active_lua_script.clear();
                saveConfigLocked();
            }
            emitJson(json({ {"type", "lua_loaded"}, {"path", path}, {"code", code}, {"active", engine_lua_is_active() != 0} }).dump());
        } else if (cmd == "lua_apply") {
            if (m_autoTestRunning.load()) return;
            std::string code = j.value("code", "");
            std::string name = j.value("name", "inline.lua");
            if (trimStr(code).empty()) {
                engine_lua_unload();
                {
                    std::lock_guard<std::mutex> lk(m_cfgMutex);
                    m_cfg.active_lua_script.clear();
                    saveConfigLocked();
                }
                emitJson(json({ {"type", "lua_status"}, {"ok", true}, {"active", false}, {"msg", "unloaded"} }).dump());
                return;
            }
            char errBuf[512] = {0};
            int ok = engine_lua_load_string(code.c_str(), name.c_str(), errBuf, sizeof(errBuf));
            if (!ok || !engine_lua_is_active()) {
                emitJson(json({ {"type", "lua_status"}, {"ok", false}, {"active", engine_lua_is_active() != 0}, {"msg", errBuf} }).dump());
                return;
            }
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.active_lua_script = (name == "inline.lua") ? "" : name;
                saveConfigLocked();
            }
            emitJson(json({ {"type", "lua_status"}, {"ok", true}, {"active", true}, {"msg", name} }).dump());
        } else if (cmd == "lua_save") {
            if (m_autoTestRunning.load()) return;
            std::string code = j.value("code", "");
            std::string name = trimStr(j.value("name", "custom_bypass.lua"));
            if (name.empty() || name == "inline.lua") name = "custom_bypass.lua";
            if (name.size() < 4 || name.substr(name.size() - 4) != ".lua") name += ".lua";
            /* Санитайз имени файла (только basename) */
            size_t sl = name.find_last_of("\\/");
            if (sl != std::string::npos) name = name.substr(sl + 1);
            std::wstring full = scriptsDirW() + L"\\" + utf8ToWide(name);
            if (!atomicWriteFileUtf8(full, code)) {
                emitJson(json({ {"type", "lua_status"}, {"ok", false}, {"active", engine_lua_is_active() != 0}, {"msg", "Write failed"} }).dump());
                return;
            }
            char errBuf[512] = {0};
            int ok = engine_lua_load_string(code.c_str(), name.c_str(), errBuf, sizeof(errBuf));
            if (ok && engine_lua_is_active()) {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.active_lua_script = name;
                saveConfigLocked();
            }
            pushFullState();
            emitJson(json({ {"type", "lua_status"}, {"ok", ok != 0}, {"active", engine_lua_is_active() != 0}, {"msg", ok ? name : std::string(errBuf)} }).dump());
        } else if (cmd == "lua_open_folder") {
            ShellExecuteW(m_hwnd, L"open", scriptsDirW().c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } else if (cmd == "download_list") {
            std::string which = j.value("which", "");
            if (which == "af_community") startOnlineListDownload("AntiFilter Community", "https://community.antifilter.download/list/domains.lst", false);
            else if (which == "af_rkn") startOnlineListDownload("Full RKN Registry", "https://antifilter.download/list/domains.lst", false);
            else if (which == "af_ips") startOnlineListDownload("AntiFilter IP", "https://antifilter.download/list/allyouneed.lst", true);
            else if (which == "gist_ips") startOnlineListDownload("Wildtuna Gist IP", "https://gist.githubusercontent.com/iamwildtuna/7772b7c84a11bf6e1385f23096a73a15/raw", true);
        } else if (cmd == "import_list_file") {
            if (m_downloadingList.load() || m_autoTestRunning.load()) return;
            wchar_t fileBuf[MAX_PATH] = {0};
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = m_hwnd;
            ofn.lpstrFilter = L"Lists (*.txt;*.lst)\0*.txt;*.lst\0All Files (*.*)\0*.*\0";
            ofn.lpstrFile = fileBuf;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
            if (GetOpenFileNameW(&ofn)) {
                std::string raw = readFileUtf8(fileBuf);
                std::wstring domPath = listsDirW() + L"\\extra_domains.txt";
                std::wstring ipPath  = listsDirW() + L"\\extra_ipranges.txt";
                std::set<std::string> domSet, ipSet;
                std::vector<std::string> domOut, ipOut;
                auto loadExisting = [](const std::wstring &p, std::set<std::string> &st, std::vector<std::string> &v) {
                    std::istringstream iss(readFileUtf8(p));
                    std::string l;
                    while (std::getline(iss, l)) { l = trimStr(l); if (!l.empty() && st.insert(l).second) v.push_back(l); }
                };
                loadExisting(domPath, domSet, domOut);
                loadExisting(ipPath, ipSet, ipOut);
                int dBefore = static_cast<int>(domOut.size()), iBefore = static_cast<int>(ipOut.size());
                std::istringstream iss(raw);
                std::string line;
                while (std::getline(iss, line)) {
                    line = trimStr(line);
                    if (line.empty() || line[0] == '#' || line.rfind("//", 0) == 0) continue;
                    std::string tok;
                    for (size_t i = 0; i <= line.size(); ++i) {
                        char c = (i < line.size()) ? line[i] : ' ';
                        if (c == ',' || c == ';' || std::isspace(static_cast<unsigned char>(c))) {
                            if (!tok.empty()) {
                                if (tok[0] == '#' || tok.rfind("//", 0) == 0) break;
                                if (isIpv4OrCidr(tok)) { if (ipSet.insert(tok).second) ipOut.push_back(tok); }
                                else { std::string d = cleanDomain(tok); if (!d.empty() && domSet.insert(d).second) domOut.push_back(d); }
                                tok.clear();
                            }
                        } else tok.push_back(c);
                    }
                }
                auto joinVec = [](const std::vector<std::string> &v) {
                    std::string r; for (size_t i = 0; i < v.size(); ++i) { if (i) r += "\n"; r += v[i]; } return r;
                };
                if (static_cast<int>(domOut.size()) > dBefore) atomicWriteFileUtf8(domPath, joinVec(domOut));
                if (static_cast<int>(ipOut.size()) > iBefore) atomicWriteFileUtf8(ipPath, joinVec(ipOut));
                {
                    std::lock_guard<std::mutex> lk(m_cfgMutex);
                    applyListsToCoreLocked();
                }
                emitJson(json({
                    {"type", "list_done"},
                    {"source", "File import"},
                    {"is_ip", false},
                    {"added", static_cast<int>(domOut.size()) - dBefore + static_cast<int>(ipOut.size()) - iBefore},
                    {"total", static_cast<int>(domOut.size() + ipOut.size())},
                    {"ext_domains", static_cast<int>(domOut.size())},
                    {"ext_ips", static_cast<int>(ipOut.size())},
                    {"error", ""}
                }).dump());
            }
        } else if (cmd == "clear_lists") {
            if (m_downloadingList.load() || m_autoTestRunning.load()) return;
            DeleteFileW((listsDirW() + L"\\extra_domains.txt").c_str());
            DeleteFileW((listsDirW() + L"\\extra_ipranges.txt").c_str());
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                applyListsToCoreLocked();
            }
            pushFullState();
        } else if (cmd == "tg_toggle") {
            toggleTelegram();
        } else if (cmd == "tg_connect_uri") {
            if (!m_tgRunning.load()) startTelegramAsync(false);
            std::string uri;
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                uri = "tg://socks?server=127.0.0.1&port=" + std::to_string(m_cfg.tg_port);
                if (m_cfg.tg_allow_lan) {
                    uri += "&user=" + urlEncodeParam(m_cfg.tg_lan_user) + "&pass=" + urlEncodeParam(m_cfg.tg_lan_pass);
                }
            }
            ShellExecuteW(m_hwnd, L"open", utf8ToWide(uri).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
        } else if (cmd == "tg_set_lan") {
            bool lan = j.value("lan", false);
            int port;
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.tg_allow_lan = lan;
                port = m_cfg.tg_port;
                saveConfigLocked();
            }
            if (m_tgRunning.load()) {
                if (!lan) configureFirewallAsync(false, port);
                spawnBg([this]() {
                    engine_tg_proxy_stop();
                    m_tgRunning.store(false);
                    startTelegramAsync(false, true);
                });
            } else {
                configureFirewallAsync(lan, port);
            }
            pushFullState();
        } else if (cmd == "tg_apply_pro") {
            int port = std::clamp(j.value("port", 1080), 1024, 65535);
            std::string worker = trimStr(j.value("worker", ""));
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.tg_port = port;
                m_cfg.tg_custom_domain = worker;
                saveConfigLocked();
            }
            if (m_tgRunning.load()) {
                spawnBg([this]() {
                    engine_tg_proxy_stop();
                    m_tgRunning.store(false);
                    startTelegramAsync(false, true);
                });
            }
            pushFullState();
        } else if (cmd == "tg_test_dcs") {
            runTelegramDcProbeAsync(j.value("worker", ""));
        } else if (cmd == "autotest_start") {
            std::string raw = j.value("hosts", "");
            int suite = j.value("suite", 1);
            bool quick = j.value("quick", false);
            bool fastStop = j.value("fast_stop", quick);
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.autotest_suite = suite;
                if (!raw.empty()) m_cfg.autotest_hosts = raw;
                saveConfigLocked();
            }
            std::vector<std::string> hosts;
            std::string tok;
            for (size_t i = 0; i <= raw.size(); ++i) {
                char c = (i < raw.size()) ? raw[i] : ' ';
                if (c == ',' || std::isspace(static_cast<unsigned char>(c))) {
                    if (!tok.empty()) {
                        std::string h = cleanProbeTarget(tok);
                        if (!h.empty() && std::find(hosts.begin(), hosts.end(), h) == hosts.end()) hosts.push_back(h);
                        tok.clear();
                    }
                } else tok.push_back(c);
            }
            if (hosts.empty()) hosts = { "www.youtube.com", "i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg", "discord.com", "roblox.com", "rutracker.org" };
            runAutoTest(std::move(hosts), quick, fastStop);
        } else if (cmd == "autotest_stop") {
            m_autoTestCancel.store(true);
        } else if (cmd == "diag_run") {
            runDiagnosticsAsync();
        } else if (cmd == "open_url") {
            std::string u = j.value("url", "");
            if (u.rfind("https://", 0) == 0) {
                ShellExecuteW(m_hwnd, L"open", utf8ToWide(u).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
            }
        } else if (cmd == "copy_text") {
            std::string txt = j.value("text", "");
            std::wstring w = utf8ToWide(txt);
            if (OpenClipboard(m_hwnd)) {
                EmptyClipboard();
                SIZE_T bytes = (w.size() + 1) * sizeof(wchar_t);
                HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
                if (hMem) {
                    void *dst = GlobalLock(hMem);
                    if (dst) {
                        std::memcpy(dst, w.c_str(), bytes);
                        GlobalUnlock(hMem);
                        if (!SetClipboardData(CF_UNICODETEXT, hMem)) {
                            GlobalFree(hMem);
                        }
                    } else {
                        GlobalFree(hMem);
                    }
                }
                CloseClipboard();
            }
        } else if (cmd == "import_profile") {
            if (m_autoTestRunning.load()) return;
            wchar_t fileBuf[MAX_PATH] = {0};
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = m_hwnd;
            ofn.lpstrFilter = L"Profiles (*.json;*.txt)\0*.json;*.txt\0All Files (*.*)\0*.*\0";
            ofn.lpstrFile = fileBuf;
            ofn.nMaxFile = MAX_PATH;
            ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR;
            if (GetOpenFileNameW(&ofn)) {
                std::string raw = readFileUtf8(fileBuf);
                std::string cmdline, hl, ipr;
                try {
                    json pj = json::parse(raw);
                    cmdline = pj.value("cmdline", "");
                    hl = pj.value("hostlist", "");
                    ipr = pj.value("ip_ranges", "");
                } catch (...) {
                    cmdline = trimStr(raw);
                }
                strategy_t parsed{};
                std::string err;
                if (!CmdlineParser::parse(cmdline, &parsed, &err)) {
                    emitJson(json({ {"type", "toast"}, {"level", "error"}, {"msg", err} }).dump());
                    return;
                }
                {
                    std::lock_guard<std::mutex> lk(m_cfgMutex);
                    m_cfg.active_preset = static_cast<int>(CmdlineParser::presets().size());
                    m_cfg.custom_cmdline = CmdlineParser::format(parsed);
                    m_strategy = parsed;
                    if (!hl.empty()) m_cfg.hostlist = hl;
                    if (!ipr.empty()) m_cfg.ip_ranges = ipr;
                    applyListsToCoreLocked();
                    saveConfigLocked();
                }
                pushFullState();
                if (engine_is_running()) {
                    enqueueEngineTask([this]() {
                        strategy_t s; { std::lock_guard<std::mutex> lk(m_cfgMutex); s = m_strategy; }
                        engine_stop(); engine_start(&s);
                    });
                }
                emitJson(json({ {"type", "toast"}, {"level", "ok"}, {"msg", "imported"} }).dump());
            }
        } else if (cmd == "export_profile") {
            wchar_t fileBuf[MAX_PATH] = L"my-profile.json";
            OPENFILENAMEW ofn{};
            ofn.lStructSize = sizeof(ofn);
            ofn.hwndOwner = m_hwnd;
            ofn.lpstrFilter = L"JSON Profile (*.json)\0*.json\0Cmdline Text (*.txt)\0*.txt\0";
            ofn.lpstrFile = fileBuf;
            ofn.nMaxFile = MAX_PATH;
            ofn.lpstrDefExt = L"json";
            ofn.Flags = OFN_OVERWRITEPROMPT | OFN_NOCHANGEDIR;
            if (GetSaveFileNameW(&ofn)) {
                std::wstring path(fileBuf);
                std::string outData;
                {
                    std::lock_guard<std::mutex> lk(m_cfgMutex);
                    std::string cmdStr = CmdlineParser::format(m_strategy);
                    if (path.size() >= 4 && _wcsicmp(path.c_str() + path.size() - 4, L".txt") == 0) {
                        outData = cmdStr;
                    } else {
                        outData = json({
                            {"name", "BypassDPI 3.0 Profile"},
                            {"cmdline", cmdStr},
                            {"hostlist", m_cfg.hostlist},
                            {"ip_ranges", m_cfg.ip_ranges}
                        }).dump(2);
                    }
                }
                atomicWriteFileUtf8(path, outData);
                emitJson(json({ {"type", "toast"}, {"level", "ok"}, {"msg", "exported"} }).dump());
            }
        }
    } catch (...) {
    }
}
