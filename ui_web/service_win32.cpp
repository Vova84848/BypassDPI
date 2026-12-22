#include "service_win32.h"
#include "app_backend.h"
#include "cmdline_parser.h"
#include "engine.h"
#include "logger.h"
#include "../third_party/json/json.hpp"

#include <shlobj.h>
#include <algorithm>
#include <cstring>
#include <string>
#include <vector>

using json = nlohmann::json;

namespace BypassService {

namespace {

SERVICE_STATUS_HANDLE g_svcStatusHandle = nullptr;
SERVICE_STATUS g_svcStatus{};
HANDLE g_stopEvent = nullptr;

bool isReparse(const std::wstring &p) {
    return AppBackend::isReparsePointPath(p);
}

bool readFileUtf8LocalStatus(const std::wstring &path, std::string &out, bool &exists) {
    out.clear();
    exists = false;
    if (path.empty() || isReparse(path)) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) {
        DWORD err = GetLastError();
        return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND);
    }
    if (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    exists = true;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(h, &fi) || (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(h);
        return false;
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 16 * 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    if (sz.QuadPart > 0) {
        out.resize(static_cast<size_t>(sz.QuadPart));
        DWORD rd = 0;
        if (!ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &rd, nullptr)) {
            CloseHandle(h);
            out.clear();
            return false;
        }
        out.resize(rd);
    }
    CloseHandle(h);
    return true;
}

std::string readFileUtf8Local(const std::wstring &path) {
    std::string out;
    bool exists = false;
    if (!readFileUtf8LocalStatus(path, out, exists) || !exists) return {};
    return out;
}

bool writeFileAtomicLocal(const std::wstring &path, const std::string &data) {
    size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        std::wstring parent = path.substr(0, slash);
        CreateDirectoryW(parent.c_str(), nullptr);
        if (isReparse(parent)) return false;
    }
    if (isReparse(path)) return false;
    std::wstring tmp = path + L".tmp";
    if (isReparse(tmp)) return false;

    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(h, &fi) || (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(h);
        DeleteFileW(tmp.c_str());
        return false;
    }
    DWORD wr = 0;
    BOOL ok = TRUE;
    if (!data.empty()) {
        ok = WriteFile(h, data.data(), static_cast<DWORD>(data.size()), &wr, nullptr) &&
             wr == static_cast<DWORD>(data.size());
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

bool copyFileIfPresent(const std::wstring &src, const std::wstring &dst) {
    std::string data;
    bool exists = false;
    if (!readFileUtf8LocalStatus(src, data, exists)) return false;
    if (exists && !data.empty()) {
        return writeFileAtomicLocal(dst, data);
    }
    if (isReparse(dst)) return false;
    if (DeleteFileW(dst.c_str())) return true;
    DWORD err = GetLastError();
    return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND);
}

void reportServiceState(DWORD state, DWORD exitCode = NO_ERROR, DWORD waitHint = 0) {
    static DWORD checkPoint = 1;
    g_svcStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_svcStatus.dwCurrentState = state;
    g_svcStatus.dwWin32ExitCode = exitCode;
    g_svcStatus.dwWaitHint = waitHint;
    g_svcStatus.dwControlsAccepted = (state == SERVICE_RUNNING)
        ? (SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN)
        : 0;
    g_svcStatus.dwCheckPoint = (state == SERVICE_RUNNING || state == SERVICE_STOPPED) ? 0 : checkPoint++;
    if (g_svcStatusHandle) {
        SetServiceStatus(g_svcStatusHandle, &g_svcStatus);
    }
}

DWORD WINAPI serviceCtrlHandler(DWORD ctrl, DWORD, LPVOID, LPVOID) {
    switch (ctrl) {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            reportServiceState(SERVICE_STOP_PENDING, NO_ERROR, 5000);
            if (g_stopEvent) SetEvent(g_stopEvent);
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
        default:
            return ERROR_CALL_NOT_IMPLEMENTED;
    }
}

bool waitServiceState(SC_HANDLE svc, DWORD targetState, DWORD timeoutMs) {
    ULONGLONG t0 = GetTickCount64();
    while ((GetTickCount64() - t0) < timeoutMs) {
        SERVICE_STATUS ss{};
        if (!QueryServiceStatus(svc, &ss)) return false;
        if (ss.dwCurrentState == targetState) return true;
        Sleep(150);
    }
    return false;
}

std::string formatWin32Err(DWORD err) {
    return "Win32 error " + std::to_string(err);
}

void WINAPI serviceMain(DWORD, LPWSTR *) {
    g_svcStatusHandle = RegisterServiceCtrlHandlerExW(kServiceName, serviceCtrlHandler, nullptr);
    if (!g_svcStatusHandle) return;

    reportServiceState(SERVICE_START_PENDING, NO_ERROR, 5000);
    g_stopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!g_stopEvent) {
        reportServiceState(SERVICE_STOPPED, GetLastError());
        return;
    }

    /* Загружаем конфигурацию из %ProgramData%\BypassDPI\config.json */
    const std::wstring dir = serviceDataDirW();
    strategy_t strat = CmdlineParser::presetStrategy(8);
    std::string hostlist = engine_get_default_hostlist();
    std::string ipRanges = engine_get_default_ip_ranges();
    std::string activeLua;
    bool tgAuto = false;
    int tgPort = 1080;
    bool tgLan = false;
    std::string tgUser = "tg";
    std::string tgPass;
    std::string tgCustom;

    std::string raw = readFileUtf8Local(dir + L"\\config.json");
    if (!raw.empty()) {
        try {
            json j = json::parse(raw);
            if (j.is_object()) {
                int activePreset = (j.contains("active_preset") && j["active_preset"].is_number_integer())
                    ? j["active_preset"].get<int>() : 8;
                std::string customCmd = (j.contains("custom_cmdline") && j["custom_cmdline"].is_string())
                    ? j["custom_cmdline"].get<std::string>() : "";
                bool allDom = (j.contains("all_domains") && j["all_domains"].is_boolean())
                    ? j["all_domains"].get<bool>() : false;

                const int customIdx = static_cast<int>(CmdlineParser::presets().size());
                strategy_t parsed{};
                if (activePreset >= customIdx && !customCmd.empty() &&
                    CmdlineParser::parse(customCmd, &parsed, nullptr)) {
                    strat = parsed;
                } else {
                    activePreset = std::clamp(activePreset, 0, customIdx - 1);
                    strat = CmdlineParser::presetStrategy(activePreset);
                }
                if (allDom) strat.all_domains = 1;

                if (j.contains("hostlist") && j["hostlist"].is_string()) {
                    hostlist = j["hostlist"].get<std::string>();
                }
                if (j.contains("ip_ranges") && j["ip_ranges"].is_string()) {
                    ipRanges = j["ip_ranges"].get<std::string>();
                }
                if (j.contains("active_lua_script") && j["active_lua_script"].is_string()) {
                    activeLua = j["active_lua_script"].get<std::string>();
                }
                if (j.contains("tg_auto_start") && j["tg_auto_start"].is_boolean()) {
                    tgAuto = j["tg_auto_start"].get<bool>();
                }
                if (j.contains("tg_port") && j["tg_port"].is_number_integer()) {
                    tgPort = std::clamp(j["tg_port"].get<int>(), 1024, 65535);
                }
                if (j.contains("tg_allow_lan") && j["tg_allow_lan"].is_boolean()) {
                    tgLan = j["tg_allow_lan"].get<bool>();
                }
                if (j.contains("tg_lan_pass") && j["tg_lan_pass"].is_string()) {
                    tgPass = j["tg_lan_pass"].get<std::string>();
                }
                if (j.contains("tg_custom_domain") && j["tg_custom_domain"].is_string()) {
                    tgCustom = j["tg_custom_domain"].get<std::string>();
                }
            }
        } catch (...) {
            /* При битом JSON используем безопасный пресет по умолчанию */
        }
    }

    /* Подмешиваем внешние списки, если есть */
    std::string extDom = readFileUtf8Local(dir + L"\\lists\\extra_domains.txt");
    if (!extDom.empty()) hostlist += "\n" + extDom;
    std::string extIps = readFileUtf8Local(dir + L"\\lists\\extra_ipranges.txt");
    if (!extIps.empty()) ipRanges += "\n" + extIps;

    engine_set_hostlist(hostlist.c_str());
    engine_set_ip_ranges(ipRanges.c_str());

    if (!activeLua.empty()) {
        std::wstring lp = AppBackend::resolveScriptPathW(activeLua);
        if (!lp.empty()) {
            char errBuf[256] = {0};
            engine_lua_load_file(AppBackend::wideToUtf8(lp).c_str(), errBuf, sizeof(errBuf));
        }
    }

    int err = engine_start(&strat);
    if (err != ENGINE_OK && err != ENGINE_ERR_ALREADY_RUNNING) {
        engine_lua_unload();
        CloseHandle(g_stopEvent);
        g_stopEvent = nullptr;
        reportServiceState(SERVICE_STOPPED, ERROR_SERVICE_SPECIFIC_ERROR);
        return;
    }

    if (tgAuto) {
        /* AUDIT-14/L-1: в режиме службы никогда не поднимаем LAN-прокси с пустым паролем */
        bool safeLan = tgLan && !tgUser.empty() && !tgPass.empty();
        engine_tg_proxy_start(
            static_cast<uint16_t>(tgPort), safeLan ? 1 : 0,
            safeLan ? tgUser.c_str() : nullptr,
            safeLan ? tgPass.c_str() : nullptr,
            tgCustom.empty() ? nullptr : tgCustom.c_str());
    }

    reportServiceState(SERVICE_RUNNING);

    WaitForSingleObject(g_stopEvent, INFINITE);

    if (engine_tg_proxy_is_running()) {
        engine_tg_proxy_stop();
    }
    engine_stop();
    engine_lua_unload();

    CloseHandle(g_stopEvent);
    g_stopEvent = nullptr;
    reportServiceState(SERVICE_STOPPED);
}

} // namespace

std::wstring serviceDataDirW() {
#ifdef BYPASSDPI_TEST_BUILD
    wchar_t envDir[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableW(L"BYPASSDPI_SERVICE_DIR", envDir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring d(envDir, n);
        CreateDirectoryW(d.c_str(), nullptr);
        return d;
    }
#endif
    /* AUDIT-03: %ProgramData%\BypassDPI создаётся с явным Admin/SYSTEM-only DACL */
    std::wstring dir = AppBackend::secureAdminDataDirW();
    if (!dir.empty()) return dir;
    return L"C:\\ProgramData\\BypassDPI";
}

bool syncConfigFromUserDir(const std::wstring &userDataDir) {
    if (userDataDir.empty()) return false;
    std::wstring svcDir = serviceDataDirW();
    if (isReparse(svcDir)) return false;

    std::string cfg;
    bool cfgExists = false;
    if (!readFileUtf8LocalStatus(userDataDir + L"\\config.json", cfg, cfgExists) || !cfgExists || cfg.empty()) {
        return false;
    }

    std::wstring svcLists = svcDir + L"\\lists";
    if (!CreateDirectoryW(svcLists.c_str(), nullptr) && GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
    }
    if (isReparse(svcLists)) return false;

    const std::wstring dstDom = svcLists + L"\\extra_domains.txt";
    const std::wstring dstIp  = svcLists + L"\\extra_ipranges.txt";
    /* Снимок предыдущего extra_domains.txt, чтобы при ошибке копирования второго списка
     * не оставлять каталог службы в рассогласованном состоянии и не записывать новый config.json */
    std::string prevDom;
    bool hadPrevDom = false;
    readFileUtf8LocalStatus(dstDom, prevDom, hadPrevDom);

    if (!copyFileIfPresent(userDataDir + L"\\lists\\extra_domains.txt", dstDom)) {
        return false;
    }
    if (!copyFileIfPresent(userDataDir + L"\\lists\\extra_ipranges.txt", dstIp)) {
        if (hadPrevDom) writeFileAtomicLocal(dstDom, prevDom);
        else DeleteFileW(dstDom.c_str());
        return false;
    }

    /* Если служба использует изолированную копию бинарников (%ProgramData%\BypassDPI\service_bin),
     * синхронизируем активный Lua-скрипт в service_bin\scripts перед записью config.json. */
    std::wstring svcBinScripts = svcDir + L"\\service_bin\\scripts";
    DWORD sbAttr = GetFileAttributesW((svcDir + L"\\service_bin").c_str());
    if (sbAttr != INVALID_FILE_ATTRIBUTES && (sbAttr & FILE_ATTRIBUTE_DIRECTORY) && !isReparse(svcDir + L"\\service_bin")) {
        try {
            json cj = json::parse(cfg);
            if (cj.is_object() && cj.contains("active_lua_script") && cj["active_lua_script"].is_string()) {
                std::string activeLua = cj["active_lua_script"].get<std::string>();
                if (!activeLua.empty()) {
                    std::wstring srcLua = AppBackend::resolveScriptPathW(activeLua);
                    std::string safeName = AppBackend::sanitizeScriptFilename(activeLua);
                    if (!srcLua.empty() && !safeName.empty()) {
                        CreateDirectoryW(svcBinScripts.c_str(), nullptr);
                        if (!isReparse(svcBinScripts)) {
                            std::wstring dstLua = svcBinScripts + L"\\" + AppBackend::utf8ToWide(safeName);
                            if (!copyFileIfPresent(srcLua, dstLua)) {
                                return false;
                            }
                        }
                    }
                }
            }
        } catch (...) {
            /* ignore parse issues here; serviceMain has its own fallback */
        }
    }

    if (!writeFileAtomicLocal(svcDir + L"\\config.json", cfg)) return false;
    return true;
}

std::wstring queryInstalledBinDirW() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return {};
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_CONFIG);
    if (!svc) {
        CloseServiceHandle(scm);
        return {};
    }
    DWORD needed = 0;
    QueryServiceConfigW(svc, nullptr, 0, &needed);
    std::wstring dir;
    if (needed > 0 && needed <= 65536) {
        std::vector<uint8_t> buf(needed);
        auto *cfg = reinterpret_cast<LPQUERY_SERVICE_CONFIGW>(buf.data());
        if (QueryServiceConfigW(svc, cfg, needed, &needed) && cfg->lpBinaryPathName && cfg->lpBinaryPathName[0]) {
            std::wstring exe = AppBackend::extractExePathFromShellCommand(cfg->lpBinaryPathName);
            size_t sl = exe.find_last_of(L"\\/");
            if (sl != std::wstring::npos) dir = exe.substr(0, sl);
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return dir;
}

void queryStatus(bool &installed, bool &running) {
    installed = false;
    running = false;
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_QUERY_STATUS);
    if (svc) {
        installed = true;
        SERVICE_STATUS ss{};
        if (QueryServiceStatus(svc, &ss)) {
            running = (ss.dwCurrentState == SERVICE_RUNNING || ss.dwCurrentState == SERVICE_START_PENDING);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

bool installAndStart(const std::wstring &userDataDir, std::string &errOut) {
    errOut.clear();
    wchar_t exe[MAX_PATH] = {0};
    DWORD elen = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (elen == 0 || elen >= MAX_PATH) {
        errOut = "Cannot resolve BypassDPI.exe path";
        return false;
    }
    std::wstring exePath(exe, elen);
    if (isReparse(exePath)) {
        errOut = "Refusing to register reparse-point executable as service";
        return false;
    }
    size_t sl = exePath.find_last_of(L"\\/");
    std::wstring exeDir = (sl != std::wstring::npos) ? exePath.substr(0, sl) : L".";

    /* AUDIT-03: если портативная папка доступна на запись обычным пользователям,
     * копируем бинарники и скрипты в защищённый Admin/SYSTEM-only каталог %ProgramData%\BypassDPI\service_bin
     * и регистрируем службу строго оттуда — исключает LPE (Standard User -> SYSTEM) через подмену DLL/Lua. */
    std::wstring svcExePath = exePath;
    if (!AppBackend::isDirWritableOnlyByAdminsW(exeDir)) {
        std::wstring svcBinDir = serviceDataDirW() + L"\\service_bin";
        if (!AppBackend::ensureAdminOnlyDirW(svcBinDir)) {
            errOut = "Cannot secure Admin-only directory for Windows Service";
            return false;
        }
        auto copyRequired = [&](const wchar_t *relName, bool required) -> bool {
            std::wstring src = exeDir + L"\\" + relName;
            std::wstring dst = svcBinDir + L"\\" + relName;
            if (isReparse(src) || isReparse(dst)) return false;
            if (GetFileAttributesW(src.c_str()) == INVALID_FILE_ATTRIBUTES) return !required;
            return CopyFileW(src.c_str(), dst.c_str(), FALSE) != FALSE;
        };
        if (!copyRequired(L"BypassDPI.exe", true) ||
            !copyRequired(L"WinDivert.dll", true) ||
            !copyRequired(L"WinDivert64.sys", true) ||
            !copyRequired(L"bypassdpi_fast.dll", false)) {
            errOut = "Failed to mirror service binaries into protected ProgramData directory";
            return false;
        }
        std::wstring srcScripts = exeDir + L"\\scripts";
        std::wstring dstScripts = svcBinDir + L"\\scripts";
        if (AppBackend::ensureAdminOnlyDirW(dstScripts) && !isReparse(srcScripts)) {
            WIN32_FIND_DATAW fd{};
            HANDLE hf = FindFirstFileW((srcScripts + L"\\*.lua").c_str(), &fd);
            if (hf != INVALID_HANDLE_VALUE) {
                do {
                    if (!(fd.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT))) {
                        std::wstring s = srcScripts + L"\\" + fd.cFileName;
                        std::wstring d = dstScripts + L"\\" + fd.cFileName;
                        if (!isReparse(s) && !isReparse(d)) CopyFileW(s.c_str(), d.c_str(), FALSE);
                    }
                } while (FindNextFileW(hf, &fd));
                FindClose(hf);
            }
        }
        svcExePath = svcBinDir + L"\\BypassDPI.exe";
    }
    if (!syncConfigFromUserDir(userDataDir)) {
        errOut = "Failed to sync configuration and lists into service directory";
        return false;
    }

    std::wstring binPath = L"\"" + svcExePath + L"\" --service";
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        errOut = "OpenSCManager failed (" + formatWin32Err(GetLastError()) + ")";
        return false;
    }

    const DWORD kSvcRights = SERVICE_CHANGE_CONFIG | SERVICE_START | SERVICE_STOP | SERVICE_QUERY_STATUS;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, kSvcRights);
    if (!svc) {
        svc = CreateServiceW(
            scm, kServiceName, kServiceDisplayName,
            kSvcRights, SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
            binPath.c_str(), nullptr, nullptr, L"Tcpip\0", nullptr, nullptr);
        if (!svc) {
            errOut = "CreateService failed (" + formatWin32Err(GetLastError()) + ")";
            CloseServiceHandle(scm);
            return false;
        }
    } else {
        ChangeServiceConfigW(
            svc, SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL,
            binPath.c_str(), nullptr, nullptr, L"Tcpip\0", nullptr, nullptr, kServiceDisplayName);
    }

    SERVICE_DESCRIPTIONW desc{};
    desc.lpDescription = const_cast<LPWSTR>(kServiceDescription);
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);

    /* AUDIT-24: автоматический перезапуск службы при сбое (5с -> 15с -> 60с) */
    SC_ACTION actions[3] = {
        { SC_ACTION_RESTART, 5000 },
        { SC_ACTION_RESTART, 15000 },
        { SC_ACTION_RESTART, 60000 }
    };
    SERVICE_FAILURE_ACTIONSW fa{};
    fa.dwResetPeriod = 86400;
    fa.cActions = 3;
    fa.lpsaActions = actions;
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);

    SERVICE_STATUS ss{};
    bool ok = true;
    if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState == SERVICE_RUNNING) {
        /* Перезапускаем, чтобы подхватить обновлённый конфиг */
        if (ControlService(svc, SERVICE_CONTROL_STOP, &ss)) {
            waitServiceState(svc, SERVICE_STOPPED, 5000);
        }
    }
    if (!StartServiceW(svc, 0, nullptr)) {
        DWORD e = GetLastError();
        if (e != ERROR_SERVICE_ALREADY_RUNNING) {
            errOut = "StartService failed (" + formatWin32Err(e) + ")";
            ok = false;
        }
    } else {
        ok = waitServiceState(svc, SERVICE_RUNNING, 6000);
        if (!ok) errOut = "Service did not reach RUNNING state in time";
    }

    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool startService(std::string &errOut) {
    errOut.clear();
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { errOut = formatWin32Err(GetLastError()); return false; }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_START | SERVICE_QUERY_STATUS);
    if (!svc) {
        errOut = "Service is not installed";
        CloseServiceHandle(scm);
        return false;
    }
    bool ok = true;
    if (!StartServiceW(svc, 0, nullptr)) {
        DWORD e = GetLastError();
        if (e != ERROR_SERVICE_ALREADY_RUNNING) {
            errOut = "StartService failed (" + formatWin32Err(e) + ")";
            ok = false;
        }
    } else {
        ok = waitServiceState(svc, SERVICE_RUNNING, 6000);
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool stopService(std::string &errOut) {
    errOut.clear();
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { errOut = formatWin32Err(GetLastError()); return false; }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS);
    if (!svc) {
        CloseServiceHandle(scm);
        return true;
    }
    SERVICE_STATUS ss{};
    bool ok = true;
    if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState != SERVICE_STOPPED) {
        if (ControlService(svc, SERVICE_CONTROL_STOP, &ss)) {
            ok = waitServiceState(svc, SERVICE_STOPPED, 6000);
        } else {
            DWORD e = GetLastError();
            if (e != ERROR_SERVICE_NOT_ACTIVE) {
                errOut = "ControlService(STOP) failed (" + formatWin32Err(e) + ")";
                ok = false;
            }
        }
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return ok;
}

bool uninstallService(std::string &errOut) {
    errOut.clear();
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) { errOut = formatWin32Err(GetLastError()); return false; }
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_STOP | SERVICE_QUERY_STATUS | DELETE);
    if (!svc) {
        CloseServiceHandle(scm);
        return true;
    }
    SERVICE_STATUS ss{};
    if (QueryServiceStatus(svc, &ss) && ss.dwCurrentState != SERVICE_STOPPED) {
        if (ControlService(svc, SERVICE_CONTROL_STOP, &ss)) {
            waitServiceState(svc, SERVICE_STOPPED, 6000);
        }
    }
    bool ok = (DeleteService(svc) != FALSE);
    if (!ok) {
        DWORD e = GetLastError();
        if (e == ERROR_SERVICE_MARKED_FOR_DELETE) ok = true;
        else errOut = "DeleteService failed (" + formatWin32Err(e) + ")";
    }
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    /* AUDIT-18: при удалении службы также подчищаем правила брандмауэра Telegram LAN Proxy */
    if (ok) {
        AppBackend::cleanupFirewallRulesSync();
    }
    return ok;
}

int runDispatcher() {
    SERVICE_TABLE_ENTRYW table[] = {
        { const_cast<LPWSTR>(kServiceName), serviceMain },
        { nullptr, nullptr }
    };
    return StartServiceCtrlDispatcherW(table) ? 0 : 1;
}

} // namespace BypassService
