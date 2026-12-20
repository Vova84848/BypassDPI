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

std::string readFileUtf8Local(const std::wstring &path) {
    if (path.empty() || isReparse(path)) return {};
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return {};
    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(h, &fi) || (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(h);
        return {};
    }
    LARGE_INTEGER sz{};
    std::string out;
    if (GetFileSizeEx(h, &sz) && sz.QuadPart > 0 && sz.QuadPart <= 16 * 1024 * 1024) {
        out.resize(static_cast<size_t>(sz.QuadPart));
        DWORD rd = 0;
        if (!ReadFile(h, out.data(), static_cast<DWORD>(out.size()), &rd, nullptr)) out.clear();
        else out.resize(rd);
    }
    CloseHandle(h);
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

void copyFileIfPresent(const std::wstring &src, const std::wstring &dst) {
    std::string data = readFileUtf8Local(src);
    if (!data.empty()) {
        writeFileAtomicLocal(dst, data);
    } else if (!isReparse(dst)) {
        DeleteFileW(dst.c_str());
    }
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

                if (j.contains("hostlist") && j["hostlist"].is_string() && !j["hostlist"].get<std::string>().empty()) {
                    hostlist = j["hostlist"].get<std::string>();
                }
                if (j.contains("ip_ranges") && j["ip_ranges"].is_string() && !j["ip_ranges"].get<std::string>().empty()) {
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
        engine_tg_proxy_start(
            static_cast<uint16_t>(tgPort), tgLan ? 1 : 0,
            tgLan ? tgUser.c_str() : nullptr,
            tgLan ? tgPass.c_str() : nullptr,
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
    wchar_t envDir[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableW(L"BYPASSDPI_SERVICE_DIR", envDir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring d(envDir, n);
        CreateDirectoryW(d.c_str(), nullptr);
        return d;
    }
    wchar_t pd[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, pd))) {
        std::wstring dir = std::wstring(pd) + L"\\BypassDPI";
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir;
    }
    return L"C:\\ProgramData\\BypassDPI";
}

bool syncConfigFromUserDir(const std::wstring &userDataDir) {
    if (userDataDir.empty()) return false;
    std::wstring svcDir = serviceDataDirW();
    if (isReparse(svcDir)) return false;

    std::string cfg = readFileUtf8Local(userDataDir + L"\\config.json");
    if (cfg.empty()) return false;
    if (!writeFileAtomicLocal(svcDir + L"\\config.json", cfg)) return false;

    std::wstring svcLists = svcDir + L"\\lists";
    CreateDirectoryW(svcLists.c_str(), nullptr);
    copyFileIfPresent(userDataDir + L"\\lists\\extra_domains.txt", svcLists + L"\\extra_domains.txt");
    copyFileIfPresent(userDataDir + L"\\lists\\extra_ipranges.txt", svcLists + L"\\extra_ipranges.txt");
    return true;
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
    syncConfigFromUserDir(userDataDir);

    std::wstring binPath = L"\"" + exePath + L"\" --service";
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE);
    if (!scm) {
        errOut = "OpenSCManager failed (" + formatWin32Err(GetLastError()) + ")";
        return false;
    }

    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_ALL_ACCESS);
    if (!svc) {
        svc = CreateServiceW(
            scm, kServiceName, kServiceDisplayName,
            SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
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
