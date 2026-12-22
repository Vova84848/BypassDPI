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

struct DohAdapterBackup {
    uint32_t if_index = 0;
    std::string guid;
    std::string name;
    bool was_static = false;
    std::string prev_servers; /* comma-separated IPv4s if was_static */
};

struct DohProviderSpec {
    const char *id;
    const char *name;
    const char *doh_url;
    const char *doh_host;
    const char *primary_ip;   /* static anycast IP or fallback IP */
    const char *secondary_ip; /* optional static secondary or fallback */
    bool resolve_live;        /* true for dynamic hosts like comss/xbox/malw */
};

struct ComboRule {
    std::string host;
    std::vector<std::string> domains;
    int cand_row = -1;
    std::string cand_name;
    std::string cand_cmdline;
    int latency_ms = 0;
};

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

    /* System DNS-over-HTTPS (1-click) */
    std::string doh_active_id;
    std::string doh_last_id = "cloudflare";
    std::string doh_mode; /* "", "doh", "partial", "plain_fallback" */
    std::vector<DohAdapterBackup> doh_backup;
    std::vector<std::string> doh_applied_ips;
};

class AppBackend {
public:
    using EmitFn = std::function<void(std::string)>;

    explicit AppBackend(EmitFn emitFn);
    ~AppBackend();

    void setWindowHandle(HWND hwnd) { m_hwnd = hwnd; }

    /* Вызывается при открытии/пересоздании WebView2: отдаёт полный снапшот состояния + историю логов */
    void pushFullState(bool forceReset = false);

    /* Вызывается на UI-потоке при получении JSON-сообщения из JS */
    void handleMessage(const std::string &jsonText);

    /* Управление из трея / Win32 */
    void toggleBypass();
    void startBypass();
    void stopBypass();
    void requestFastShutdown();
    void toggleTelegram();
    void setAutoStart(bool enable);
    void setCloseToTray(bool enable);
    void autoStartTelegramIfSaved();

    bool isBypassRunning() const { return engine_is_running() != 0; }
    bool isTelegramRunning() const { return m_tgRunning.load(); }
    bool isAutoTestRunning() const { return m_autoTestRunning.load(); }
    bool isDohBusy() const { return m_dohBusy.load(); }
    bool closeToTray() const;
    bool windowsAutoStart() const;
    std::string language() const;
    std::string theme() const;

    /* Периодический тик (раз в 500мс с UI-таймера) для обновления статистики и сброса батча логов */
    void pollTick();
    void flushLogs();

    /* Хелперы путей */
    static std::wstring appDataDirW();
    static std::wstring secureAdminDataDirW();
    static bool ensureAdminOnlyDirW(const std::wstring &dir);
    static bool isDirWritableOnlyByAdminsW(const std::wstring &dir);
    static bool validateZipEntriesNoTraversal(const std::wstring &zipPath);
    static void cleanupFirewallRulesSync();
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
    static const DohProviderSpec *findDohProvider(const std::string &id);
    static bool isValidIpv4Literal(const std::string &ip);
    static bool isPhysicalInternetAdapter(uint32_t ifType, const std::wstring &desc, const std::wstring &friendly);
    static int compareSemVer(const std::string &a, const std::string &b);
    static std::string extractExpectedSha256(const std::string &digestField, const std::string &releaseBody,
                                             const std::string &assetName);
    static bool isAllowedReleaseDownloadUrl(const std::string &url);
    static std::vector<std::string> expandServiceDomains(const std::string &host);
    static std::string generateComboLuaScript(const std::string &baseName, const strategy_t &baseStrat,
                                              const std::vector<ComboRule> &rules);
    static const char *appVersionString();
    static std::string wideToUtf8(const std::wstring &w);
    static std::wstring utf8ToWide(const std::string &s);
    static std::wstring controlPipeNameW();
    static std::wstring controlTokenPathW();
    std::string handleControlRequest(const std::string &requestJson);
#ifdef BYPASSDPI_TEST_BUILD
    struct TestAdapterSpec {
        uint32_t if_index = 0;
        std::string guid;
        std::string name;
        std::string current_dns;
        bool has_static_reg = false;
        std::string static_reg_servers;
    };
    using TestProcessHook = std::function<DWORD(const std::wstring &exe, const std::wstring &args)>;
    using TestAdaptersHook = std::function<std::vector<TestAdapterSpec>()>;
    static void setTestProcessHook(TestProcessHook hook);
    static void setTestAdaptersHook(TestAdaptersHook hook);
    void waitBackgroundIdleForTest(DWORD maxMs = 5000);
#endif

private:
    void loadConfig();
    bool saveConfigLocked();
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
    void applySystemDohAsync(const std::string &providerId);
    void restoreSystemDohAsync();
    void resetDnsToDhcpAsync();
    void emitDohState(const std::string &errorMsg = "", const std::string &toastKey = "",
                      const std::string &toastLevel = "");
    void checkUpdateAsync(bool silent);
    void downloadAndApplyUpdateAsync();
    void emitUpdateState(const std::string &status = "", const std::string &errorMsg = "");
    void applyAutoCombo();
    void emitServiceState(const std::string &errorMsg = "", const std::string &toastKey = "");
    void serviceActionAsync(const std::string &action);
    void runTelegramDcProbeAsync(const std::string &customDomain);
    void startTelegramAsync(bool silent, bool configureFw = true);
    void stopTelegramAsync(bool clearAutoStart);
    void restartTelegramAsync(bool configureFw);
    void configureFirewallAsync(bool enable, int port);

    static bool atomicWriteFileUtf8(const std::wstring &path, const std::string &data);
    static std::string readFileUtf8(const std::wstring &path);
    static bool readFileUtf8Status(const std::wstring &path, std::string &out);
    static int countNonEmptyLines(const std::wstring &path);
    static std::string generateRandomPassword();
    static bool setWindowsAutostartTask(bool enable);
    static DWORD runHiddenProcess(const std::wstring &exe, const std::wstring &args,
                                  DWORD timeoutMs = 5000, const std::atomic<bool> *cancelFlag = nullptr);

    EmitFn m_emitFn;
    HWND m_hwnd = nullptr;

    mutable std::mutex m_cfgMutex;
    AppConfig m_cfg;
    strategy_t m_strategy{};
    std::string m_pendingStartProfile;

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

    /* Downloads, Diagnostics, System DoH, Auto-Update, AutoTest Combo & Windows Service */
    std::atomic<bool> m_downloadingList{false};
    std::atomic<bool> m_diagRunning{false};
    std::atomic<bool> m_dohBusy{false};
    std::mutex m_dohMutex;

    std::atomic<bool> m_updateBusy{false};
    std::atomic<bool> m_updateCheckedOnce{false};
    std::mutex m_updateMutex;
    bool m_updateAvailable = false;
    std::string m_updateLatestTag;
    std::string m_updateReleaseUrl;
    std::string m_updateDownloadUrl;
    std::string m_updateAssetName;
    std::string m_updateExpectedSha256;

    std::mutex m_comboMutex;
    int m_lastComboBaseRow = -1;
    std::vector<ComboRule> m_lastComboRules;

    std::atomic<bool> m_svcBusy{false};
    std::mutex m_svcMutex;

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

    /* Local Authenticated Named Pipe Control Server (for bypassdpi-mcp / CLI automation) */
    void startControlPipeServer();
    void stopControlPipeServer();
    void controlPipeLoop();
    HANDLE m_ctlStopEvent = nullptr;
    std::thread m_ctlThread;
    std::string m_ctlToken;
};

#endif // APP_BACKEND_H
