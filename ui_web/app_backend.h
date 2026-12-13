#ifndef APP_BACKEND_H
#define APP_BACKEND_H

#include "strategy.h"
#include "engine.h"
#include "cmdline_parser.h"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
#include <vector>
#include <windows.h>

struct AppConfig {
    std::string lang = "ru";
    std::string theme = "obsidian";
    bool pro_mode = false;
    bool close_to_tray = true;
    bool windows_autostart = false;

    int active_preset = 8;
    std::string custom_cmdline;

    int fake_ttl = 8;
    int auto_ttl_delta = 2;
    int split_pos = 0;
    int repeats = 3;
    int fragment_count = 16;
    int fooling_mode = 0;
    int quic_mode = 1;
    bool all_domains = false;
    bool syndata_on_syn = false;
    int seqovl = 0;
    int wssize = 0;
    int wssize_scale = 0;
    int udplen_inc = 0;
    bool wgobfs = false;
    bool auto_circular = false;
    bool smart_tls_fake = false;
    std::string fake_host;

    std::string active_lua_script;
    std::string hostlist;
    std::string ip_ranges;

    /* Telegram proxy */
    bool tg_auto_start = false;
    int tg_port = 1080;
    bool tg_allow_lan = false;
    std::string tg_lan_user = "tg";
    std::string tg_lan_pass;
    std::string tg_custom_domain;

    /* AutoTest */
    int autotest_suite = 1;
    std::string autotest_hosts;
};

class AppBackend {
public:
    using EmitFn = std::function<void(std::string)>;

    explicit AppBackend(EmitFn emitFn);
    ~AppBackend();

    void setWindowHandle(HWND hwnd) { m_hwnd = hwnd; }

    /* Вызывается при открытии/пересоздании WebView2: отдаёт полный снапшот состояния + историю логов */
    void pushFullState();

    /* Вызывается на UI-потоке при получении JSON-сообщения из JS */
    void handleMessage(const std::string &jsonText);

    /* Управление из трея / Win32 */
    void toggleBypass();
    void startBypass();
    void stopBypass();
    void toggleTelegram();
    void setAutoStart(bool enable);
    void setCloseToTray(bool enable);
    void autoStartTelegramIfSaved();

    bool isBypassRunning() const { return engine_is_running() != 0; }
    bool isTelegramRunning() const { return m_tgRunning.load(); }
    bool isAutoTestRunning() const { return m_autoTestRunning.load(); }
    bool closeToTray() const;
    bool windowsAutoStart() const;
    std::string language() const;
    std::string theme() const;

    /* Периодический тик (раз в 500мс с UI-таймера) для обновления статистики и сброса батча логов */
    void pollTick();
    void flushLogs();

    /* Хелперы путей */
    static std::wstring appDataDirW();
    static std::wstring listsDirW();
    static std::wstring scriptsDirW();
    static std::wstring system32ToolPath(const wchar_t *toolName);
    static std::wstring resolveScriptPathW(const std::string &path);
    static std::string sanitizeScriptFilename(const std::string &raw);
    static bool isReparsePointPath(const std::wstring &path);
    static bool isAllowedExternalUrl(const std::string &url);
    static bool openUnelevated(HWND hwnd, const std::wstring &target, const std::wstring &args = L"");
    static std::wstring extractExePathFromShellCommand(const std::wstring &cmd);
    static std::wstring findTelegramClientExe();
    static bool openTelegramUri(HWND hwnd, const std::wstring &uri);
    static std::string wideToUtf8(const std::wstring &w);
    static std::wstring utf8ToWide(const std::string &s);

private:
    void loadConfig();
    void saveConfigLocked();
    void syncStrategyFromConfigLocked();
    void syncConfigFieldsFromStrategyLocked(const strategy_t &s);
    void applyListsToCoreLocked();
    void applyListsToCoreAsync();
    void refreshExtraListCounts();
    void enqueueEngineTask(std::function<void()> fn);
    void enqueueEngineRestart(bool reloadLists = false);
    void drainEngineQueue();
    void emitJson(const std::string &payload);
    void rememberEvent(std::string &slot, const std::string &payload);

    void onEngineLog(int level, const std::string &msg);
    void runAutoTest(std::vector<std::string> hosts, bool quickSetup, bool fastStop = false);
    void startOnlineListDownload(const std::string &sourceName, const std::string &url, bool isIpList);
    void runDiagnosticsAsync();
    void runTelegramDcProbeAsync(const std::string &customDomain);
    void startTelegramAsync(bool silent, bool configureFw = true);
    void stopTelegramAsync(bool clearAutoStart);
    void restartTelegramAsync(bool configureFw);
    void configureFirewallAsync(bool enable, int port);

    static bool atomicWriteFileUtf8(const std::wstring &path, const std::string &data);
    static std::string readFileUtf8(const std::wstring &path);
    static int countNonEmptyLines(const std::wstring &path);
    static std::string generateRandomPassword();
    static bool setWindowsAutostartTask(bool enable);
    static void runHiddenProcess(const std::wstring &exe, const std::wstring &args,
                                 DWORD timeoutMs = 5000, const std::atomic<bool> *cancelFlag = nullptr);

    EmitFn m_emitFn;
    HWND m_hwnd = nullptr;

    mutable std::mutex m_cfgMutex;
    AppConfig m_cfg;
    strategy_t m_strategy{};

    /* Serial engine task queue thread */
    std::mutex m_qMutex;
    std::condition_variable m_qCv;
    std::deque<std::function<void()>> m_engineQueue;
    std::thread m_engineThread;
    std::atomic<bool> m_shuttingDown{false};
    std::atomic<bool> m_engineOpInFlight{false};
    std::atomic<bool> m_desiredBypassRunning{false};

    /* Cached extra list counts to avoid 16-24MB disk reads on UI thread (BDPI-058) */
    std::atomic<int> m_extDomainCount{0};
    std::atomic<int> m_extIpCount{0};

    /* Last background results replayed on tray restore (BDPI-053) */
    std::mutex m_lastEventsMutex;
    std::string m_lastAutoTestEvent;
    std::string m_lastDiagEvent;
    std::string m_lastListDoneEvent;
    std::string m_lastTgDcEvent;

    /* AutoTest */
    std::atomic<bool> m_autoTestRunning{false};
    std::atomic<bool> m_autoTestCancel{false};
    std::mutex m_autoTestThreadMutex;
    std::thread m_autoTestThread;

    /* Telegram */
    std::atomic<bool> m_tgRunning{false};
    std::atomic<bool> m_tgBusy{false};
    std::atomic<bool> m_dcProbeRunning{false};
    std::mutex m_tgOpMutex;
    std::mutex m_fwMutex;

    /* Downloads & Diagnostics */
    std::atomic<bool> m_downloadingList{false};
    std::atomic<bool> m_diagRunning{false};

    /* Bounded Log ring buffer + history for tray restore */
    struct LogEntry {
        int level;
        std::string time;
        std::string msg;
    };
    std::mutex m_logMutex;
    std::vector<LogEntry> m_pendingLogs;
    std::deque<LogEntry> m_recentLogs;
    int m_droppedLogs = 0;

    /* Tracked worker threads joined on completion and shutdown */
    struct BgTask {
        std::thread th;
        std::shared_ptr<std::atomic<bool>> done;
    };
    std::mutex m_bgMutex;
    std::vector<BgTask> m_bgThreads;
    void spawnBg(std::function<void()> fn);
    void reapFinishedBgLocked();
};

#endif // APP_BACKEND_H
