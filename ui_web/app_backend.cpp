#include <winsock2.h>
#include <ws2tcpip.h>
#include "app_backend.h"
#include "app_messages.h"
#include "service_win32.h"
#include "logger.h"
#include "../third_party/json/json.hpp"

#include <shlobj.h>
#include <exdisp.h>
#include <shldisp.h>
#include <shellapi.h>
#include <commdlg.h>
#include <tlhelp32.h>
#include <iphlpapi.h>
#include <sddl.h>
#include <aclapi.h>
#include <bcrypt.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <fstream>
#include <future>
#include <random>
#include <sstream>
#include <unordered_set>

using json = nlohmann::json;

namespace {
std::mutex g_backendLogMutex;
AppBackend *g_backendLogTarget = nullptr;
std::function<void(int, const std::string&)> g_backendLogBridge;

#ifdef BYPASSDPI_TEST_BUILD
std::mutex g_testHookMutex;
AppBackend::TestProcessHook g_testProcessHook;
AppBackend::TestAdaptersHook g_testAdaptersHook;
#endif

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
    if (sl != std::string::npos) tok.resize(sl);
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
#ifdef BYPASSDPI_TEST_BUILD
    wchar_t overrideDir[MAX_PATH] = {0};
    DWORD n = GetEnvironmentVariableW(L"BYPASSDPI_APPDATA_DIR", overrideDir, MAX_PATH);
    if (n > 0 && n < MAX_PATH) {
        std::wstring dir(overrideDir, n);
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir;
    }
#endif
    wchar_t path[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_APPDATA, nullptr, 0, path))) {
        std::wstring dir = std::wstring(path) + L"\\BypassDPI";
        CreateDirectoryW(dir.c_str(), nullptr);
        return dir;
    }
    return L".";
}

bool AppBackend::ensureAdminOnlyDirW(const std::wstring &dir) {
    if (dir.empty()) return false;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            L"D:P(A;OICI;GA;;;BA)(A;OICI;GA;;;SY)", SDDL_REVISION_1, &sd, nullptr) || !sd) {
        return false;
    }
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.lpSecurityDescriptor = sd;
    sa.bInheritHandle = FALSE;

    /* Создаём родительский каталог, если это подкаталог %ProgramData%\BypassDPI\... */
    size_t sl = dir.find_last_of(L"\\/");
    if (sl != std::wstring::npos && sl > 2) {
        std::wstring parent = dir.substr(0, sl);
        if (GetFileAttributesW(parent.c_str()) == INVALID_FILE_ATTRIBUTES) {
            CreateDirectoryW(parent.c_str(), &sa);
        }
    }
    CreateDirectoryW(dir.c_str(), &sa);

    bool ok = !isReparsePointPath(dir);
    DWORD attr = GetFileAttributesW(dir.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES || !(attr & FILE_ATTRIBUTE_DIRECTORY)) {
        ok = false;
    }
    if (ok) {
        BOOL daclPresent = FALSE, daclDefaulted = FALSE;
        PACL dacl = nullptr;
        if (GetSecurityDescriptorDacl(sd, &daclPresent, &dacl, &daclDefaulted) && daclPresent && dacl) {
            DWORD rc = SetNamedSecurityInfoW(
                const_cast<LPWSTR>(dir.c_str()), SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                nullptr, nullptr, dacl, nullptr);
            if (rc != ERROR_SUCCESS) {
#ifndef BYPASSDPI_TEST_BUILD
                ok = false;
#endif
            }
        }
    }
    LocalFree(sd);
    return ok;
}

std::wstring AppBackend::secureAdminDataDirW() {
#ifdef BYPASSDPI_TEST_BUILD
    return appDataDirW();
#else
    wchar_t pd[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_COMMON_APPDATA, nullptr, 0, pd))) {
        std::wstring dir = std::wstring(pd) + L"\\BypassDPI";
        if (ensureAdminOnlyDirW(dir)) return dir;
    }
    return {};
#endif
}

bool AppBackend::isDirWritableOnlyByAdminsW(const std::wstring &dir) {
    if (dir.empty() || isReparsePointPath(dir)) return false;
    PACL dacl = nullptr;
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (GetNamedSecurityInfoW(dir.c_str(), SE_FILE_OBJECT, DACL_SECURITY_INFORMATION,
                              nullptr, nullptr, &dacl, nullptr, &sd) != ERROR_SUCCESS || !sd) {
        return false;
    }
    if (!dacl) {
        LocalFree(sd);
        return false; /* NULL DACL = Everyone Full Control */
    }
    ACL_SIZE_INFORMATION info{};
    if (!GetAclInformation(dacl, &info, sizeof(info), AclSizeInformation)) {
        LocalFree(sd);
        return false;
    }
    const DWORD kWriteMask = FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA |
                             FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER |
                             GENERIC_WRITE | GENERIC_ALL;
    bool safe = true;
    for (DWORD i = 0; i < info.AceCount; ++i) {
        LPVOID rawAce = nullptr;
        if (!GetAce(dacl, i, &rawAce) || !rawAce) continue;
        auto *hdr = reinterpret_cast<PACE_HEADER>(rawAce);
        if (hdr->AceType != ACCESS_ALLOWED_ACE_TYPE) continue;
        auto *ace = reinterpret_cast<PACCESS_ALLOWED_ACE>(rawAce);
        if ((ace->Mask & kWriteMask) == 0) continue;
        PSID sid = reinterpret_cast<PSID>(&ace->SidStart);
        if (IsWellKnownSid(sid, WinBuiltinAdministratorsSid) ||
            IsWellKnownSid(sid, WinLocalSystemSid)) {
            continue;
        }
        safe = false;
        break;
    }
    LocalFree(sd);
    return safe;
}

bool AppBackend::validateZipEntriesNoTraversal(const std::wstring &zipPath) {
    if (zipPath.empty() || isReparsePointPath(zipPath)) return false;
    HANDLE h = CreateFileW(zipPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION fi{};
    LARGE_INTEGER sz{};
    if (!GetFileInformationByHandle(h, &fi) || (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) ||
        !GetFileSizeEx(h, &sz) || sz.QuadPart < 22 || sz.QuadPart > 64LL * 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    std::vector<uint8_t> buf(static_cast<size_t>(sz.QuadPart));
    DWORD rd = 0;
    bool readOk = ReadFile(h, buf.data(), static_cast<DWORD>(buf.size()), &rd, nullptr) && rd == buf.size();
    CloseHandle(h);
    if (!readOk) return false;

    auto readU16 = [&](size_t off) -> uint16_t {
        return static_cast<uint16_t>(buf[off] | (static_cast<uint16_t>(buf[off + 1]) << 8));
    };
    auto readU32 = [&](size_t off) -> uint32_t {
        return static_cast<uint32_t>(buf[off]) |
               (static_cast<uint32_t>(buf[off + 1]) << 8) |
               (static_cast<uint32_t>(buf[off + 2]) << 16) |
               (static_cast<uint32_t>(buf[off + 3]) << 24);
    };

    /* Ищем End-of-Central-Directory (PK\x05\x06) с конца файла */
    size_t minSearch = (buf.size() > 65557) ? (buf.size() - 65557) : 0;
    size_t eocd = std::string::npos;
    for (size_t pos = buf.size() - 22; ; --pos) {
        if (buf[pos] == 0x50 && buf[pos + 1] == 0x4B && buf[pos + 2] == 0x05 && buf[pos + 3] == 0x06) {
            eocd = pos;
            break;
        }
        if (pos == minSearch) break;
    }
    if (eocd == std::string::npos) return false;

    uint16_t entries = readU16(eocd + 10);
    uint32_t cdSize  = readU32(eocd + 12);
    uint32_t cdOff   = readU32(eocd + 16);
    if (entries == 0 || cdOff > buf.size() || cdSize > buf.size() - cdOff) return false;

    size_t cur = cdOff;
    size_t cdEnd = static_cast<size_t>(cdOff) + cdSize;
    for (uint16_t idx = 0; idx < entries; ++idx) {
        if (cur + 46 > cdEnd) return false;
        if (buf[cur] != 0x50 || buf[cur + 1] != 0x4B || buf[cur + 2] != 0x01 || buf[cur + 3] != 0x02) {
            return false;
        }
        uint16_t verMade  = readU16(cur + 4);
        uint16_t nameLen  = readU16(cur + 28);
        uint16_t extraLen = readU16(cur + 30);
        uint16_t commLen  = readU16(cur + 32);
        uint32_t extAttr  = readU32(cur + 38);
        if (cur + 46 + nameLen + extraLen + commLen > cdEnd) return false;

        /* Отклоняем Unix symlinks (S_IFLNK = 0120000) */
        if ((verMade >> 8) == 3 && (((extAttr >> 16) & 0170000u) == 0120000u)) {
            return false;
        }
        if (nameLen == 0) return false;
        std::string name(reinterpret_cast<const char *>(buf.data() + cur + 46), nameLen);
        if (name[0] == '/' || name[0] == '\\') return false;
        for (char c : name) {
            if (c == '\0' || c == ':') return false; /* NUL / drive letter / NTFS ADS */
        }
        /* Проверяем каждый сегмент пути на ".." */
        size_t segStart = 0;
        for (size_t i = 0; i <= name.size(); ++i) {
            if (i == name.size() || name[i] == '/' || name[i] == '\\') {
                if (i - segStart == 2 && name[segStart] == '.' && name[segStart + 1] == '.') {
                    return false;
                }
                segStart = i + 1;
            }
        }
        cur += 46 + nameLen + extraLen + commLen;
    }
    return true;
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

bool AppBackend::isReparsePointPath(const std::wstring &path) {
    if (path.empty()) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    return (attr != INVALID_FILE_ATTRIBUTES) && ((attr & FILE_ATTRIBUTE_REPARSE_POINT) != 0);
}

std::wstring AppBackend::resolveScriptPathW(const std::string &path) {
    if (path.empty()) return {};
    std::wstring sdir = scriptsDirW();
    wchar_t canonDir[MAX_PATH * 2] = {0};
    DWORD dlen = GetFullPathNameW(sdir.c_str(), MAX_PATH * 2, canonDir, nullptr);
    if (dlen == 0 || dlen >= MAX_PATH * 2) return {};
    std::wstring baseDir(canonDir, dlen);
    if (!baseDir.empty() && baseDir.back() != L'\\') baseDir.push_back(L'\\');
    if (isReparsePointPath(sdir)) return {};

    std::wstring raw = utf8ToWide(path);
    if (raw.empty()) return {};
    /* Поддерживаем как имя файла (foo.lua), так и полный путь строго внутри scriptsDirW() */
    std::wstring candidate = (raw.find_first_of(L"\\/:") == std::wstring::npos)
        ? (baseDir + raw)
        : raw;

    wchar_t canonTarget[MAX_PATH * 2] = {0};
    DWORD tlen = GetFullPathNameW(candidate.c_str(), MAX_PATH * 2, canonTarget, nullptr);
    if (tlen == 0 || tlen >= MAX_PATH * 2) return {};
    std::wstring target(canonTarget, tlen);

    if (target.size() <= baseDir.size() ||
        _wcsnicmp(target.c_str(), baseDir.c_str(), baseDir.size()) != 0) {
        return {};
    }
    if (target.size() < 4 || _wcsicmp(target.c_str() + target.size() - 4, L".lua") != 0) {
        return {};
    }
    if (isReparsePointPath(target)) return {};
    return target;
}

bool AppBackend::atomicWriteFileUtf8(const std::wstring &path, const std::string &data) {
    size_t slash = path.find_last_of(L"\\/");
    if (slash != std::wstring::npos) {
        std::wstring parent = path.substr(0, slash);
        CreateDirectoryW(parent.c_str(), nullptr);
        if (isReparsePointPath(parent)) return false;
    }
    if (isReparsePointPath(path)) return false;

    std::wstring tmp = path + L".tmp";
    if (isReparsePointPath(tmp)) return false;

    HANDLE h = CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION fi{};
    if (GetFileInformationByHandle(h, &fi) && (fi.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT)) {
        CloseHandle(h);
        return false;
    }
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
    if (isReparsePointPath(path)) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    if (!MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        DeleteFileW(tmp.c_str());
        return false;
    }
    return true;
}

bool AppBackend::readFileUtf8Status(const std::wstring &path, std::string &out) {
    out.clear();
    if (path.empty() || isReparsePointPath(path)) return false;
    HANDLE h = CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;
    BY_HANDLE_FILE_INFORMATION fi{};
    if (!GetFileInformationByHandle(h, &fi) ||
        (fi.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))) {
        CloseHandle(h);
        return false;
    }
    LARGE_INTEGER sz{};
    if (!GetFileSizeEx(h, &sz) || sz.QuadPart < 0 || sz.QuadPart > 32LL * 1024 * 1024) {
        CloseHandle(h);
        return false;
    }
    if (sz.QuadPart == 0) {
        CloseHandle(h);
        return true;
    }
    out.resize(static_cast<size_t>(sz.QuadPart));
    DWORD rd = 0;
    if (!ReadFile(h, out.data(), static_cast<DWORD>(sz.QuadPart), &rd, nullptr)) {
        CloseHandle(h);
        out.clear();
        return false;
    }
    CloseHandle(h);
    out.resize(rd);
    if (out.size() >= 3 && static_cast<unsigned char>(out[0]) == 0xEF &&
        static_cast<unsigned char>(out[1]) == 0xBB && static_cast<unsigned char>(out[2]) == 0xBF) {
        out.erase(0, 3);
    }
    return true;
}

std::string AppBackend::readFileUtf8(const std::wstring &path) {
    std::string out;
    if (!readFileUtf8Status(path, out)) return {};
    return out;
}

int AppBackend::countNonEmptyLines(const std::wstring &path) {
    /* Zero-copy линейный подсчёт без std::istringstream и 250k строковых аллокаций (BDPI-058) */
    const std::string txt = readFileUtf8(path);
    int c = 0;
    const char *p = txt.data();
    const char *end = p + txt.size();
    while (p < end) {
        const char *nl = static_cast<const char*>(std::memchr(p, '\n', static_cast<size_t>(end - p)));
        const char *lineEnd = nl ? nl : end;
        const char *s = p;
        while (s < lineEnd && (*s == ' ' || *s == '\t' || *s == '\r')) ++s;
        if (s < lineEnd && *s != '#') ++c;
        p = nl ? (nl + 1) : end;
    }
    return c;
}

std::string AppBackend::generateRandomPassword() {
    /* AUDIT-14: 12 символов из 32-символьного алфавита (2^5 => 0 modulo bias, 60 бит энтропии)
     * строго через криптографический BCryptGenRandom вместо std::mt19937. */
    static const char kChars[33] = "abcdefghijkmnpqrstuvwxyz23456789";
    unsigned char rnd[12]{};
    if (BCryptGenRandom(nullptr, rnd, sizeof(rnd), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        std::random_device rd;
        for (auto &b : rnd) b = static_cast<unsigned char>(rd() & 0xFFu);
    }
    std::string out;
    out.reserve(12);
    for (unsigned char b : rnd) out.push_back(kChars[b & 31u]);
    return out;
}

std::wstring AppBackend::system32ToolPath(const wchar_t *toolName) {
    if (!toolName || !toolName[0]) return {};
    std::wstring name(toolName);
    if (name.find_first_of(L"\\/:") != std::wstring::npos || name.find(L"..") != std::wstring::npos) {
        return {};
    }
    wchar_t sysDir[MAX_PATH] = {0};
    UINT n = GetSystemDirectoryW(sysDir, MAX_PATH);
    if (n == 0 || n >= MAX_PATH) return {};
    std::wstring full(sysDir, n);
    if (!full.empty() && full.back() != L'\\') full.push_back(L'\\');
    full += name;
    return full;
}

DWORD AppBackend::runHiddenProcess(const std::wstring &exe, const std::wstring &args,
                                   DWORD timeoutMs, const std::atomic<bool> *cancelFlag) {
    if (exe.empty() || (cancelFlag && cancelFlag->load())) return UINT32_MAX;
    std::wstring appPath = exe;
    if (appPath.find_first_of(L"\\/") == std::wstring::npos) {
        appPath = system32ToolPath(appPath.c_str());
    }
    if (appPath.size() < 3 || appPath[1] != L':' || appPath[2] != L'\\') {
        return UINT32_MAX; /* Never invoke unqualified or relative binaries from an elevated process */
    }
#ifdef BYPASSDPI_TEST_BUILD
    {
        TestProcessHook hook;
        {
            std::lock_guard<std::mutex> lk(g_testHookMutex);
            hook = g_testProcessHook;
        }
        if (hook) return hook(appPath, args);
    }
#endif
    std::wstring cmdLine = L"\"" + appPath + L"\" " + args;
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    DWORD exitCode = UINT32_MAX;
    if (CreateProcessW(appPath.c_str(), cmdLine.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                       nullptr, nullptr, &si, &pi)) {
        ULONGLONG start = GetTickCount64();
        bool exited = false;
        while ((GetTickCount64() - start) < timeoutMs) {
            if (cancelFlag && cancelFlag->load()) break;
            if (WaitForSingleObject(pi.hProcess, 100) == WAIT_OBJECT_0) {
                exited = true;
                break;
            }
        }
        if (exited) {
            DWORD code = UINT32_MAX;
            if (GetExitCodeProcess(pi.hProcess, &code)) exitCode = code;
        } else {
            TerminateProcess(pi.hProcess, 1);
            WaitForSingleObject(pi.hProcess, 500);
        }
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    return exitCode;
}

bool AppBackend::setWindowsAutostartTask(bool enable) {
    const std::wstring schtasksPath = system32ToolPath(L"schtasks.exe");
    if (schtasksPath.empty()) return false;

    wchar_t exe[MAX_PATH] = {0};
    DWORD exeLen = GetModuleFileNameW(nullptr, exe, MAX_PATH);
    if (exeLen == 0 || exeLen >= MAX_PATH) return false;
    std::wstring exeStr(exe, exeLen);
    if (enable) {
        if (isReparsePointPath(exeStr)) {
            LOG_E("Autostart rejected: executable path is a reparse point");
            return false;
        }
        wchar_t pf[MAX_PATH] = {0};
        if (GetEnvironmentVariableW(L"ProgramFiles", pf, MAX_PATH) > 0) {
            std::wstring pfPrefix(pf);
            if (_wcsnicmp(exeStr.c_str(), pfPrefix.c_str(), pfPrefix.size()) != 0) {
                LOG_W("Security warning: autostart task with /RL HIGHEST points outside Program Files (%s)",
                      wideToUtf8(exeStr).c_str());
            }
        }
    }

    std::wstring cmd;
    if (enable) {
        cmd = L"\"" + schtasksPath + L"\" /Create /TN BypassDPI_AutoStart /SC ONLOGON /RL HIGHEST /TR \"\\\"" +
              exeStr + L"\\\" --minimized\" /F";
    } else {
        cmd = L"\"" + schtasksPath + L"\" /Delete /TN BypassDPI_AutoStart /F";
    }
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION pi{};
    if (!CreateProcessW(schtasksPath.c_str(), cmd.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &si, &pi)) {
        return false;
    }
    DWORD wait = WaitForSingleObject(pi.hProcess, 5000);
    DWORD exitCode = 1;
    if (wait == WAIT_OBJECT_0) GetExitCodeProcess(pi.hProcess, &exitCode);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (enable) return exitCode == 0;
    if (exitCode == 0) return true;
    /* AUDIT-24: при удалении проверяем, действительно ли задача отсутствует */
    DWORD qrc = runHiddenProcess(schtasksPath, L"/Query /TN BypassDPI_AutoStart", 3000, nullptr);
    return (qrc != 0);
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
            std::wstring luaPath = resolveScriptPathW(m_cfg.active_lua_script);
            if (!luaPath.empty() && GetFileAttributesW(luaPath.c_str()) != INVALID_FILE_ATTRIBUTES) {
                char errBuf[256] = {0};
                engine_lua_load_file(wideToUtf8(luaPath).c_str(), errBuf, sizeof(errBuf));
            }
        }
    }
    refreshExtraListCounts();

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

    startControlPipeServer();
}

AppBackend::~AppBackend() {
    m_shuttingDown.store(true);
    m_autoTestCancel.store(true);
    engine_cancel_http();
    stopControlPipeServer();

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

    /* AUDIT-21: сначала дожидаемся завершения m_bgThreads, и только потом окончательно
     * останавливаем engine / tg_proxy / Lua VM (убирает гонку с startTelegramAsync). */
    std::vector<BgTask> toJoin;
    {
        std::lock_guard<std::mutex> lk(m_bgMutex);
        toJoin.swap(m_bgThreads);
    }
    for (auto &t : toJoin) {
        if (t.th.joinable()) t.th.join();
    }

    bool hadTgProxy = engine_tg_proxy_is_running() != 0;
    engine_stop();
    if (hadTgProxy) {
        engine_tg_proxy_stop();
    }
    engine_lua_unload();

    /* AUDIT-18: удаляем правила брандмауэра LAN-прокси при выходе, если прокси был запущен */
    bool needFwClean = false;
    {
        std::lock_guard<std::mutex> lk(m_cfgMutex);
        needFwClean = hadTgProxy && m_cfg.tg_allow_lan;
    }
    if (needFwClean) {
        cleanupFirewallRulesSync();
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

static std::string migrateLegacyAutoTestHosts(const std::string &raw) {
    if (raw.empty()) return raw;
    std::vector<std::string> out;
    std::string tok;
    auto pushUnique = [&](const std::string &item) {
        if (item.empty()) return;
        for (const auto &ex : out) {
            if (_stricmp(ex.c_str(), item.c_str()) == 0) return;
        }
        out.push_back(item);
    };
    for (size_t i = 0; i <= raw.size(); ++i) {
        char c = (i < raw.size()) ? raw[i] : ',';
        if (c == ',' || std::isspace(static_cast<unsigned char>(c))) {
            if (!tok.empty()) {
                std::string lo = lowerStr(tok);
                /* Заменяем устаревшие apex-домены без A-записи / с чужим TLS-сертификатом */
                if (lo == "ytimg.com" || lo == "googlevideo.com") {
                    pushUnique("i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg");
                } else if (lo == "rbxcdn.com") {
                    pushUnique("clientsettings.roblox.com");
                } else {
                    pushUnique(tok);
                }
                tok.clear();
            }
        } else {
            tok.push_back(c);
        }
    }
    std::string joined;
    for (size_t i = 0; i < out.size(); ++i) {
        if (i) joined += ", ";
        joined += out[i];
    }
    return joined;
}

void AppBackend::loadConfig() {
    std::lock_guard<std::mutex> lk(m_cfgMutex);
    m_cfg.hostlist = engine_get_default_hostlist();
    m_cfg.ip_ranges = engine_get_default_ip_ranges();
    m_cfg.tg_lan_pass = generateRandomPassword();
    m_cfg.autotest_hosts = "www.youtube.com, i.ytimg.com/vi/dQw4w9WgXcQ/maxresdefault.jpg, discord.com, gateway.discord.gg, x.com, instagram.com, roblox.com, rutracker.org, soundcloud.com, twitch.tv, chatgpt.com, open.spotify.com";

    const std::string raw = readFileUtf8(appDataDirW() + L"\\config.json");
    if (!raw.empty()) {
        json j;
        bool parsedOk = false;
        try {
            j = json::parse(raw);
            parsedOk = j.is_object();
        } catch (...) {
            parsedOk = false;
        }
        if (parsedOk) {
            /* BDPI-051: пополевое чтение с проверкой типа — одно битое поле не сбрасывает весь конфиг */
            auto readStr = [&](const char *key, std::string &dst, bool nonEmptyOnly = false) {
                auto it = j.find(key);
                if (it != j.end() && it->is_string()) {
                    const std::string v = it->get<std::string>();
                    if (!nonEmptyOnly || !v.empty()) dst = v;
                }
            };
            auto readBool = [&](const char *key, bool &dst) {
                auto it = j.find(key);
                if (it != j.end() && it->is_boolean()) dst = it->get<bool>();
            };
            auto readInt = [&](const char *key, int &dst, int lo, int hi) {
                auto it = j.find(key);
                if (it != j.end() && it->is_number_integer()) {
                    dst = std::clamp(it->get<int>(), lo, hi);
                }
            };

            readStr("lang", m_cfg.lang, true);
            {
                std::string th;
                readStr("theme", th, true);
                if (th == "obsidian" || th == "light" || th == "purple" ||
                    th == "anime" || th == "cyber" || th == "ocean") {
                    m_cfg.theme = th;
                }
            }
            readBool("pro_mode", m_cfg.pro_mode);
            readBool("close_to_tray", m_cfg.close_to_tray);
            readBool("windows_autostart", m_cfg.windows_autostart);
            readInt("active_preset", m_cfg.active_preset, 0, 100);
            readStr("custom_cmdline", m_cfg.custom_cmdline);
            readInt("fake_ttl", m_cfg.fake_ttl, 0, 255);
            readInt("auto_ttl_delta", m_cfg.auto_ttl_delta, 0, 30);
            readInt("split_pos", m_cfg.split_pos, 0, 4096);
            readInt("repeats", m_cfg.repeats, 1, 20);
            readInt("fragment_count", m_cfg.fragment_count, 2, 64);
            readInt("fooling_mode", m_cfg.fooling_mode, 0, 11);
            readInt("quic_mode", m_cfg.quic_mode, 0, 3);
            readBool("all_domains", m_cfg.all_domains);
            readBool("syndata_on_syn", m_cfg.syndata_on_syn);
            readInt("seqovl", m_cfg.seqovl, 0, 652);
            readInt("wssize", m_cfg.wssize, 0, 65535);
            readInt("wssize_scale", m_cfg.wssize_scale, 0, 14);
            readInt("udplen_inc", m_cfg.udplen_inc, 0, 64);
            readBool("wgobfs", m_cfg.wgobfs);
            readBool("auto_circular", m_cfg.auto_circular);
            readBool("smart_tls_fake", m_cfg.smart_tls_fake);
            readStr("fake_host", m_cfg.fake_host);
            readStr("active_lua_script", m_cfg.active_lua_script);
            readStr("hostlist", m_cfg.hostlist);
            readStr("ip_ranges", m_cfg.ip_ranges);
            readBool("tg_auto_start", m_cfg.tg_auto_start);
            readInt("tg_port", m_cfg.tg_port, 1024, 65535);
            readBool("tg_allow_lan", m_cfg.tg_allow_lan);
            readStr("tg_lan_pass", m_cfg.tg_lan_pass, true);
            readStr("tg_custom_domain", m_cfg.tg_custom_domain);
            readInt("autotest_suite", m_cfg.autotest_suite, 0, 10);
            readStr("autotest_hosts", m_cfg.autotest_hosts, true);
            m_cfg.autotest_hosts = migrateLegacyAutoTestHosts(m_cfg.autotest_hosts);

            {
                std::string aid;
                readStr("doh_active_id", aid);
                if (aid.empty() || findDohProvider(aid) != nullptr) m_cfg.doh_active_id = aid;
                std::string lid;
                readStr("doh_last_id", lid, true);
                if (findDohProvider(lid) != nullptr) m_cfg.doh_last_id = lid;
                std::string dm;
                readStr("doh_mode", dm);
                if (dm == "doh" || dm == "partial" || dm == "plain_fallback" || dm.empty()) {
                    m_cfg.doh_mode = dm;
                }
                if (!m_cfg.doh_active_id.empty() && m_cfg.doh_mode.empty()) {
                    m_cfg.doh_mode = "doh";
                }
                auto bit = j.find("doh_backup");
                if (bit != j.end() && bit->is_array()) {
                    m_cfg.doh_backup.clear();
                    for (const auto &item : *bit) {
                        if (!item.is_object()) continue;
                        DohAdapterBackup b{};
                        if (item.contains("if_index") && item["if_index"].is_number_unsigned()) {
                            b.if_index = item["if_index"].get<uint32_t>();
                        } else if (item.contains("if_index") && item["if_index"].is_number_integer()) {
                            int v = item["if_index"].get<int>();
                            if (v > 0) b.if_index = static_cast<uint32_t>(v);
                        }
                        if (item.contains("guid") && item["guid"].is_string()) b.guid = item["guid"].get<std::string>();
                        if (item.contains("name") && item["name"].is_string()) b.name = item["name"].get<std::string>();
                        if (item.contains("was_static") && item["was_static"].is_boolean()) b.was_static = item["was_static"].get<bool>();
                        if (item.contains("prev_servers") && item["prev_servers"].is_string()) b.prev_servers = item["prev_servers"].get<std::string>();
                        if (b.if_index > 0 && m_cfg.doh_backup.size() < 16) {
                            m_cfg.doh_backup.push_back(std::move(b));
                        }
                    }
                }
            }
            if (j.contains("doh_applied_ips") && j["doh_applied_ips"].is_array()) {
                m_cfg.doh_applied_ips.clear();
                for (const auto &ipItem : j["doh_applied_ips"]) {
                    if (ipItem.is_string()) {
                        std::string s = ipItem.get<std::string>();
                        if (isValidIpv4Literal(s) && m_cfg.doh_applied_ips.size() < 8) {
                            m_cfg.doh_applied_ips.push_back(std::move(s));
                        }
                    }
                }
            }
        }
    }
    syncStrategyFromConfigLocked();
}

bool AppBackend::saveConfigLocked() {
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
        {"wssize_scale", m_cfg.wssize_scale},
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
        {"doh_active_id", m_cfg.doh_active_id},
        {"doh_last_id", m_cfg.doh_last_id},
        {"doh_mode", m_cfg.doh_mode},
    };
    json bakArr = json::array();
    for (const auto &b : m_cfg.doh_backup) {
        bakArr.push_back({
            {"if_index", b.if_index},
            {"guid", b.guid},
            {"name", b.name},
            {"was_static", b.was_static},
            {"prev_servers", b.prev_servers}
        });
    }
    j["doh_backup"] = std::move(bakArr);
    j["doh_applied_ips"] = m_cfg.doh_applied_ips;
    bool ok = atomicWriteFileUtf8(appDataDirW() + L"\\config.json", j.dump(2));
    if (!ok) {
        LOG_E("Failed to save config.json atomically");
        return false;
    }

    /* Если установлена служба Windows — держим её %ProgramData%\BypassDPI\config.json в актуальном состоянии */
    bool svcInst = false, svcRun = false;
    BypassService::queryStatus(svcInst, svcRun);
    if (svcInst) {
        BypassService::syncConfigFromUserDir(appDataDirW());
    }
    return true;
}

void AppBackend::syncConfigFieldsFromStrategyLocked(const strategy_t &s) {
    m_cfg.fake_ttl = s.fake_ttl;
    m_cfg.auto_ttl_delta = s.autottl_delta;
    m_cfg.split_pos = static_cast<int>(s.split_pos);
    m_cfg.repeats = s.repeats;
    m_cfg.fragment_count = s.fragment_count;
    m_cfg.fooling_mode = CmdlineParser::foolingModeFromFlags(s.fooling);
    m_cfg.quic_mode = static_cast<int>(s.quic_mode);
    m_cfg.all_domains = s.all_domains != 0;
    m_cfg.syndata_on_syn = s.syndata_on_syn != 0;
    m_cfg.seqovl = s.seqovl;
    m_cfg.wssize = s.wssize;
    m_cfg.wssize_scale = s.wssize_scale;
    m_cfg.udplen_inc = s.udplen_inc;
    m_cfg.wgobfs = s.wgobfs != 0;
    m_cfg.auto_circular = s.auto_circular != 0;
    m_cfg.smart_tls_fake = s.tls_mod != 0;
    m_cfg.fake_host = s.fake_host;
}

void AppBackend::syncStrategyFromConfigLocked() {
    const int customIdx = static_cast<int>(CmdlineParser::presets().size());
    if (m_cfg.active_preset >= customIdx && !m_cfg.custom_cmdline.empty()) {
        strategy_t parsed{};
        if (CmdlineParser::parse(m_cfg.custom_cmdline, &parsed, nullptr)) {
            m_strategy = parsed;
            if (m_cfg.all_domains) m_strategy.all_domains = 1;
            syncConfigFieldsFromStrategyLocked(m_strategy);
            return;
        }
    }
    m_cfg.active_preset = std::clamp(m_cfg.active_preset, 0, customIdx - 1);
    m_strategy = CmdlineParser::presetStrategy(m_cfg.active_preset);
    m_strategy.all_domains = m_cfg.all_domains ? 1 : 0;
    syncConfigFieldsFromStrategyLocked(m_strategy);
}

void AppBackend::refreshExtraListCounts() {
    int d = countNonEmptyLines(listsDirW() + L"\\extra_domains.txt");
    int ip = countNonEmptyLines(listsDirW() + L"\\extra_ipranges.txt");
    m_extDomainCount.store(d);
    m_extIpCount.store(ip);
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

void AppBackend::applyListsToCoreAsync() {
    enqueueEngineTask([this]() {
        if (m_autoTestRunning.load() || m_shuttingDown.load()) return;
        std::string userHosts, userIps;
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            userHosts = trimStr(m_cfg.hostlist);
            userIps = trimStr(m_cfg.ip_ranges);
        }
        std::string extraHosts = trimStr(readFileUtf8(listsDirW() + L"\\extra_domains.txt"));
        if (!extraHosts.empty()) userHosts = userHosts.empty() ? extraHosts : (userHosts + "\n" + extraHosts);
        engine_set_hostlist(userHosts.c_str());

        std::string extraIps = trimStr(readFileUtf8(listsDirW() + L"\\extra_ipranges.txt"));
        if (!extraIps.empty()) userIps = userIps.empty() ? extraIps : (userIps + "\n" + extraIps);
        engine_set_ip_ranges(userIps.c_str());
    });
}

void AppBackend::enqueueEngineRestart(bool reloadLists) {
    if (m_autoTestRunning.load() || m_shuttingDown.load()) return;
    m_desiredBypassRunning.store(true);
    enqueueEngineTask([this, reloadLists]() {
        if (m_autoTestRunning.load() || m_shuttingDown.load()) return;
        m_engineOpInFlight.store(true);
        strategy_t s;
        std::string userHosts, userIps;
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            s = m_strategy;
            if (reloadLists) {
                userHosts = trimStr(m_cfg.hostlist);
                userIps = trimStr(m_cfg.ip_ranges);
            }
        }
        if (reloadLists) {
            std::string extraHosts = trimStr(readFileUtf8(listsDirW() + L"\\extra_domains.txt"));
            if (!extraHosts.empty()) userHosts = userHosts.empty() ? extraHosts : (userHosts + "\n" + extraHosts);
            engine_set_hostlist(userHosts.c_str());

            std::string extraIps = trimStr(readFileUtf8(listsDirW() + L"\\extra_ipranges.txt"));
            if (!extraIps.empty()) userIps = userIps.empty() ? extraIps : (userIps + "\n" + extraIps);
            engine_set_ip_ranges(userIps.c_str());
        }
        if (engine_is_running()) engine_stop();
        engine_result_t res = engine_start(&s);
        if (res == ENGINE_ERR_NOT_ADMIN) {
            LOG_E("Запуск отклонён: запусти BypassDPI от имени Администратора");
        } else if (res == ENGINE_ERR_WINDIVERT_OPEN) {
            LOG_E("Ошибка открытия драйвера WinDivert");
        } else if (res == ENGINE_ERR_ALREADY_RUNNING) {
            LOG_W("Поток движка ещё завершается — повтори запуск через пару секунд");
            emitJson(json({ {"type", "toast"}, {"level", "error"}, {"msg", "engine_busy"} }).dump());
        }
        bool run = (engine_is_running() != 0);
        m_desiredBypassRunning.store(run);
        m_engineOpInFlight.store(false);
        emitJson(json({ {"type", "engine_state"}, {"running", run} }).dump());
        if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
    });
}

void AppBackend::drainEngineQueue() {
    if (m_shuttingDown.load()) return;
    auto barrier = std::make_shared<std::promise<void>>();
    std::future<void> fut = barrier->get_future();
    enqueueEngineTask([barrier]() { barrier->set_value(); });
    fut.wait_for(std::chrono::seconds(6));
}

void AppBackend::rememberEvent(std::string &slot, const std::string &payload) {
    {
        std::lock_guard<std::mutex> lk(m_lastEventsMutex);
        slot = payload;
    }
    emitJson(payload);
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

void AppBackend::pushFullState(bool forceReset) {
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
        int extDom = m_extDomainCount.load();
        int extIp  = m_extIpCount.load();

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
            std::wstring lp = resolveScriptPathW(m_cfg.active_lua_script);
            if (!lp.empty()) {
                luaCode = readFileUtf8(lp);
            }
        }

        st = {
            {"type", "init"},
            {"force_reset", forceReset},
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
            }},
            {"doh", {
                {"active_id", m_cfg.doh_active_id},
                {"last_id", m_cfg.doh_last_id},
                {"mode", m_cfg.doh_mode},
                {"busy", m_dohBusy.load()},
                {"has_backup", !m_cfg.doh_backup.empty()}
            }}
        };
    }

    emitJson(st.dump());
    emitDohState();
    emitServiceState();
    emitUpdateState();

    /* Тихая проверка обновлений 1 раз после первого открытия UI (не блокирует старт) */
    if (!m_updateCheckedOnce.exchange(true)) {
        checkUpdateAsync(true);
    }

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

    /* BDPI-053: восстанавливаем последние итоги фоновых операций, завершившихся в трее */
    std::string evAuto, evDiag, evList, evDc;
    {
        std::lock_guard<std::mutex> lk(m_lastEventsMutex);
        evAuto = m_lastAutoTestEvent;
        evDiag = m_lastDiagEvent;
        evList = m_lastListDoneEvent;
        evDc   = m_lastTgDcEvent;
    }
    if (!evAuto.empty()) {
        try {
            json aj = json::parse(evAuto);
            aj["replayed"] = true;
            emitJson(aj.dump());
        } catch (...) {
            emitJson(evAuto);
        }
    }
    if (!evDiag.empty()) emitJson(evDiag);
    if (!evList.empty()) emitJson(evList);
    if (!evDc.empty())   emitJson(evDc);

    pollTick();
}

void AppBackend::pollTick() {
    flushLogs();

    /* BDPI-057: периодически освобождаем завершившиеся std::thread handles даже при простое */
    {
        std::unique_lock<std::mutex> lk(m_bgMutex, std::try_to_lock);
        if (lk.owns_lock()) {
            reapFinishedBgLocked();
        }
    }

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
    m_desiredBypassRunning.store(true);
    enqueueEngineTask([this]() {
        /* Если работает фоновая служба Windows — останавливаем её, чтобы не конфликтовать за WinDivert */
        bool svcInst = false, svcRun = false;
        BypassService::queryStatus(svcInst, svcRun);
        if (svcRun) {
            std::string serr;
            BypassService::stopService(serr);
            emitServiceState();
        }
        strategy_t strat;
        std::string userHosts, userIps;
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            userHosts = trimStr(m_cfg.hostlist);
            userIps = trimStr(m_cfg.ip_ranges);
            strat = m_strategy;
        }
        std::string extraHosts = trimStr(readFileUtf8(listsDirW() + L"\\extra_domains.txt"));
        if (!extraHosts.empty()) userHosts = userHosts.empty() ? extraHosts : (userHosts + "\n" + extraHosts);
        engine_set_hostlist(userHosts.c_str());
        std::string extraIps = trimStr(readFileUtf8(listsDirW() + L"\\extra_ipranges.txt"));
        if (!extraIps.empty()) userIps = userIps.empty() ? extraIps : (userIps + "\n" + extraIps);
        engine_set_ip_ranges(userIps.c_str());

        std::string startErr;
        if (!engine_is_running()) {
            engine_result_t res = engine_start(&strat);
            if (res == ENGINE_ERR_NOT_ADMIN) {
                LOG_E("Запуск отклонён: запусти BypassDPI от имени Администратора");
                startErr = "not_admin";
            } else if (res == ENGINE_ERR_WINDIVERT_OPEN) {
                LOG_E("Ошибка открытия драйвера WinDivert");
                startErr = "windivert_open";
            } else if (res == ENGINE_ERR_ALREADY_RUNNING) {
                LOG_W("Поток движка ещё завершается — повтори запуск через пару секунд");
                startErr = "engine_busy";
                emitJson(json({ {"type", "toast"}, {"level", "error"}, {"msg", "engine_busy"} }).dump());
            } else if (res != ENGINE_OK) {
                startErr = "engine_start_failed";
            }
        }
        bool run = (engine_is_running() != 0);
        std::string pendingProf;
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            pendingProf.swap(m_pendingStartProfile);
        }
        m_desiredBypassRunning.store(run);
        m_engineOpInFlight.store(false);
        emitJson(json({
            {"type", "engine_state"},
            {"running", run},
            {"started_profile", run ? pendingProf : std::string()},
            {"start_error", run ? std::string() : startErr}
        }).dump());
        if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
    });
}

void AppBackend::requestFastShutdown() {
    m_shuttingDown.store(true);
    m_autoTestCancel.store(true);
    engine_cancel_http();
    /* Выполняем остановку WinDivert вне главного Win32 UI-потока (WM_ENDSESSION) */
    {
        std::lock_guard<std::mutex> lk(m_qMutex);
        m_engineQueue.clear();
        m_engineQueue.push_back([]() {
            engine_stop();
            if (engine_tg_proxy_is_running()) {
                engine_tg_proxy_stop();
            }
        });
    }
    m_qCv.notify_all();
}

void AppBackend::stopBypass() {
    if (m_autoTestRunning.load() || m_engineOpInFlight.exchange(true)) return;
    m_desiredBypassRunning.store(false);
    enqueueEngineTask([this]() {
        engine_stop();
        bool run = (engine_is_running() != 0);
        m_desiredBypassRunning.store(run);
        m_engineOpInFlight.store(false);
        emitJson(json({ {"type", "engine_state"}, {"running", run} }).dump());
        if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
    });
}

void AppBackend::toggleBypass() {
    bool cur = m_engineOpInFlight.load() ? m_desiredBypassRunning.load() : (engine_is_running() != 0);
    if (cur) stopBypass();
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
        if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
    });
}

void AppBackend::setCloseToTray(bool enable) {
    std::lock_guard<std::mutex> lk(m_cfgMutex);
    m_cfg.close_to_tray = enable;
    saveConfigLocked();
}

std::string AppBackend::sanitizeScriptFilename(const std::string &raw) {
    std::string name = trimStr(raw);
    if (name.empty() || name == "inline.lua") name = "custom_bypass.lua";
    /* Запрещаем любые разделители путей, двоеточия (NTFS ADS) и управляющие символы */
    if (name.find_first_of("\\/:*?\"<>|") != std::string::npos) return {};
    if (name.find("..") != std::string::npos) return {};
    if (name.front() == '.') return {};
    for (unsigned char c : name) {
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return {};
        }
    }
    if (name.size() < 4 || lowerStr(name.substr(name.size() - 4)) != ".lua") {
        name += ".lua";
    }
    if (name.size() > 120) return {};

    /* Запрещаем зарезервированные имена устройств Windows (CON, PRN, AUX, NUL, COM1..9, LPT1..9) */
    size_t dot = name.find('.');
    std::string stem = lowerStr((dot == std::string::npos) ? name : name.substr(0, dot));
    if (stem.empty()) return {};
    if (stem == "con" || stem == "prn" || stem == "aux" || stem == "nul") return {};
    if ((stem.size() == 4) &&
        (stem.rfind("com", 0) == 0 || stem.rfind("lpt", 0) == 0) &&
        (stem[3] >= '1' && stem[3] <= '9')) {
        return {};
    }
    return name;
}

bool AppBackend::isAllowedExternalUrl(const std::string &url) {
    if (url.size() < 12 || url.size() > 512) return false;
    if (url.rfind("https://", 0) != 0) return false;
    for (unsigned char c : url) {
        if (c <= 0x20 || c == 0x7F || c == '"' || c == '\'' || c == '<' || c == '>' || c == '\\') {
            return false;
        }
    }
    const size_t hostStart = 8;
    size_t authEnd = url.find_first_of("/?#", hostStart);
    std::string authority = (authEnd == std::string::npos)
        ? url.substr(hostStart)
        : url.substr(hostStart, authEnd - hostStart);
    if (authority.empty() || authority.find('@') != std::string::npos) return false;

    size_t colon = authority.find(':');
    if (colon != std::string::npos) {
        if (authority.substr(colon + 1) != "443") return false;
        authority.resize(colon);
    }
    std::string host = lowerStr(authority);
    static const char *kAllowedHosts[] = {
        "github.com",
        "developer.microsoft.com",
        "t.me",
        "telegram.org",
        "ntc.party"
    };
    for (const char *allowed : kAllowedHosts) {
        size_t alen = std::strlen(allowed);
        if (host == allowed) return true;
        if (host.size() > alen + 1 && host[host.size() - alen - 1] == '.' &&
            host.compare(host.size() - alen, alen, allowed) == 0) {
            return true;
        }
    }
    return false;
}

bool AppBackend::openUnelevated(HWND hwnd, const std::wstring &target, const std::wstring &args) {
    (void)hwnd;
    if (target.empty()) return false;

    /* BDPI-050: открываем URL/папку/клиент через IShellDispatch2::ShellExecute процесса Explorer.exe
     * (Medium Integrity), чтобы не запускать браузер/Проводник/Telegram с правами Администратора. */
    HRESULT coHr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
    bool launched = false;
    IShellWindows *shellWindows = nullptr;
    if (SUCCEEDED(CoCreateInstance(CLSID_ShellWindows, nullptr, CLSCTX_LOCAL_SERVER,
                                   IID_PPV_ARGS(&shellWindows))) && shellWindows) {
        VARIANT vEmpty;
        VariantInit(&vEmpty);
        long hwndDesktop = 0;
        IDispatch *dispDesktop = nullptr;
        if (SUCCEEDED(shellWindows->FindWindowSW(&vEmpty, &vEmpty, SWC_DESKTOP,
                                                 &hwndDesktop, SWFO_NEEDDISPATCH, &dispDesktop)) && dispDesktop) {
            IServiceProvider *sp = nullptr;
            if (SUCCEEDED(dispDesktop->QueryInterface(IID_PPV_ARGS(&sp))) && sp) {
                IShellBrowser *browser = nullptr;
                if (SUCCEEDED(sp->QueryService(SID_STopLevelBrowser, IID_PPV_ARGS(&browser))) && browser) {
                    IShellView *view = nullptr;
                    if (SUCCEEDED(browser->QueryActiveShellView(&view)) && view) {
                        IDispatch *dispBg = nullptr;
                        if (SUCCEEDED(view->GetItemObject(SVGIO_BACKGROUND, IID_PPV_ARGS(&dispBg))) && dispBg) {
                            IShellFolderViewDual *folderView = nullptr;
                            if (SUCCEEDED(dispBg->QueryInterface(IID_PPV_ARGS(&folderView))) && folderView) {
                                IDispatch *dispApp = nullptr;
                                if (SUCCEEDED(folderView->get_Application(&dispApp)) && dispApp) {
                                    IShellDispatch2 *shellDisp = nullptr;
                                    if (SUCCEEDED(dispApp->QueryInterface(IID_PPV_ARGS(&shellDisp))) && shellDisp) {
                                        BSTR bFile = SysAllocString(target.c_str());
                                        BSTR bArgs = args.empty() ? nullptr : SysAllocString(args.c_str());
                                        BSTR bVerb = SysAllocString(L"open");
                                        VARIANT vArgs, vDir, vVerb, vShow;
                                        VariantInit(&vArgs);
                                        VariantInit(&vDir);
                                        VariantInit(&vVerb);
                                        VariantInit(&vShow);
                                        if (bArgs) {
                                            vArgs.vt = VT_BSTR;
                                            vArgs.bstrVal = bArgs;
                                        }
                                        vVerb.vt = VT_BSTR;
                                        vVerb.bstrVal = bVerb;
                                        vShow.vt = VT_INT;
                                        vShow.intVal = SW_SHOWNORMAL;
                                        if (bFile && SUCCEEDED(shellDisp->ShellExecute(bFile, vArgs, vDir, vVerb, vShow))) {
                                            launched = true;
                                        }
                                        if (bFile) SysFreeString(bFile);
                                        if (bArgs) SysFreeString(bArgs);
                                        if (bVerb) SysFreeString(bVerb);
                                        shellDisp->Release();
                                    }
                                    dispApp->Release();
                                }
                                folderView->Release();
                            }
                            dispBg->Release();
                        }
                        view->Release();
                    }
                    browser->Release();
                }
                sp->Release();
            }
            dispDesktop->Release();
        }
        shellWindows->Release();
    }
    if (SUCCEEDED(coHr)) {
        CoUninitialize();
    }

    /* AUDIT-08: никогда не запускаем пользовательский браузер / Telegram / HKCU-бинарник
     * с правами Administrator через elevated ShellExecuteExW fallback. Если Explorer COM
     * недоступен, пробуем CreateProcessWithTokenW от Medium-токена explorer.exe (для .exe). */
    if (!launched && target.size() > 4 &&
        _wcsicmp(target.c_str() + target.size() - 4, L".exe") == 0) {
        HWND shellWnd = GetShellWindow();
        DWORD shellPid = 0;
        if (shellWnd && GetWindowThreadProcessId(shellWnd, &shellPid) && shellPid != 0) {
            HANDLE hShell = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shellPid);
            if (hShell) {
                HANDLE hTok = nullptr;
                if (OpenProcessToken(hShell, TOKEN_DUPLICATE | TOKEN_QUERY, &hTok)) {
                    HANDLE hPrim = nullptr;
                    if (DuplicateTokenEx(hTok, TOKEN_ASSIGN_PRIMARY | TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ADJUST_DEFAULT | TOKEN_ADJUST_SESSIONID,
                                         nullptr, SecurityImpersonation, TokenPrimary, &hPrim)) {
                        std::wstring cmd = L"\"" + target + L"\"";
                        if (!args.empty()) { cmd += L" "; cmd += args; }
                        STARTUPINFOW si{};
                        si.cb = sizeof(si);
                        PROCESS_INFORMATION pi{};
                        if (CreateProcessWithTokenW(hPrim, 0, target.c_str(), cmd.data(), 0,
                                                    nullptr, nullptr, &si, &pi)) {
                            CloseHandle(pi.hProcess);
                            CloseHandle(pi.hThread);
                            launched = true;
                        }
                        CloseHandle(hPrim);
                    }
                    CloseHandle(hTok);
                }
                CloseHandle(hShell);
            }
        }
    }
    return launched;
}

std::wstring AppBackend::extractExePathFromShellCommand(const std::wstring &cmd) {
    size_t i = 0;
    while (i < cmd.size() && (cmd[i] == L' ' || cmd[i] == L'\t')) ++i;
    if (i >= cmd.size()) return {};

    std::wstring path;
    if (cmd[i] == L'"') {
        size_t endQ = cmd.find(L'"', i + 1);
        if (endQ == std::wstring::npos || endQ <= i + 1) return {};
        path = cmd.substr(i + 1, endQ - i - 1);
    } else {
        size_t endSp = cmd.find_first_of(L" \t", i);
        path = (endSp == std::wstring::npos) ? cmd.substr(i) : cmd.substr(i, endSp - i);
    }

    if (path.find(L'%') != std::wstring::npos) {
        wchar_t expanded[MAX_PATH * 2] = {0};
        DWORD n = ExpandEnvironmentStringsW(path.c_str(), expanded, MAX_PATH * 2);
        if (n > 0 && n < MAX_PATH * 2) path.assign(expanded, n - 1);
    }
    if (path.size() < 4 || _wcsicmp(path.c_str() + path.size() - 4, L".exe") != 0) return {};
    return path;
}

static bool isExistingRegularExe(const std::wstring &path) {
    if (path.size() < 4) return false;
    DWORD attr = GetFileAttributesW(path.c_str());
    if (attr == INVALID_FILE_ATTRIBUTES) return false;
    if (attr & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) return false;
    return true;
}

static std::wstring readRegDefaultString(HKEY root, const std::wstring &subkey, const wchar_t *valueName = nullptr) {
    HKEY hk = nullptr;
    if (RegOpenKeyExW(root, subkey.c_str(), 0, KEY_READ, &hk) != ERROR_SUCCESS) return {};
    wchar_t buf[MAX_PATH * 4] = {0};
    DWORD cb = sizeof(buf) - sizeof(wchar_t);
    DWORD type = 0;
    std::wstring res;
    if (RegQueryValueExW(hk, valueName, nullptr, &type, reinterpret_cast<LPBYTE>(buf), &cb) == ERROR_SUCCESS &&
        (type == REG_SZ || type == REG_EXPAND_SZ) && cb >= sizeof(wchar_t)) {
        size_t len = cb / sizeof(wchar_t);
        while (len > 0 && buf[len - 1] == L'\0') --len;
        res.assign(buf, len);
    }
    RegCloseKey(hk);
    return res;
}

std::wstring AppBackend::findTelegramClientExe() {
    static const wchar_t *kKnownNames[] = {
        L"Telegram.exe", L"AyuGram.exe", L"64Gram.exe", L"Kotatogram.exe",
        L"Materialgram.exe", L"exteraGram.exe", L"Forkgram.exe", L"iMe.exe"
    };

    /* 1. Сначала ищем уже запущенный Telegram / AyuGram / 64Gram / Kotatogram */
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe{};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
            do {
                bool match = false;
                for (const wchar_t *kn : kKnownNames) {
                    if (_wcsicmp(pe.szExeFile, kn) == 0) { match = true; break; }
                }
                if (!match) continue;
                HANDLE hp = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (hp) {
                    wchar_t img[MAX_PATH * 2] = {0};
                    DWORD sz = MAX_PATH * 2;
                    if (QueryFullProcessImageNameW(hp, 0, img, &sz) && sz > 0) {
                        std::wstring cand(img, sz);
                        if (isExistingRegularExe(cand)) {
                            CloseHandle(hp);
                            CloseHandle(snap);
                            return cand;
                        }
                    }
                    CloseHandle(hp);
                }
            } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
    }

    /* 2. Проверяем ProgId в реестре (UserChoice -> известные форки -> tg), валидируя существование .exe */
    std::vector<std::wstring> progIds;
    std::wstring userChoice = readRegDefaultString(
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\tg\\UserChoice",
        L"ProgId");
    if (!userChoice.empty()) progIds.push_back(userChoice);
    for (const wchar_t *pid : { L"AyuGram.tg", L"tdesktop.tg", L"64Gram.tg", L"Kotatogram.tg", L"Materialgram.tg", L"tg" }) {
        progIds.emplace_back(pid);
    }

    for (const auto &pid : progIds) {
        for (HKEY root : { HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE }) {
            std::wstring cmd = readRegDefaultString(root, L"Software\\Classes\\" + pid + L"\\shell\\open\\command");
            if (cmd.empty()) continue;
            std::wstring exe = extractExePathFromShellCommand(cmd);
            if (isExistingRegularExe(exe)) return exe;
        }
    }

    /* 3. Стандартные пути установки Telegram Desktop / AyuGram */
    const wchar_t *envPaths[][2] = {
        { L"APPDATA",      L"\\Telegram Desktop\\Telegram.exe" },
        { L"LOCALAPPDATA", L"\\Telegram Desktop\\Telegram.exe" },
        { L"APPDATA",      L"\\AyuGram Desktop\\AyuGram.exe" },
        { L"LOCALAPPDATA", L"\\AyuGram Desktop\\AyuGram.exe" }
    };
    for (const auto &ep : envPaths) {
        wchar_t base[MAX_PATH] = {0};
        DWORD n = GetEnvironmentVariableW(ep[0], base, MAX_PATH);
        if (n > 0 && n < MAX_PATH) {
            std::wstring cand = std::wstring(base, n) + ep[1];
            if (isExistingRegularExe(cand)) return cand;
        }
    }

    return {};
}

bool AppBackend::openTelegramUri(HWND hwnd, const std::wstring &uri) {
    if (uri.rfind(L"tg://", 0) != 0) return false;
    for (wchar_t ch : uri) {
        if (ch <= 0x20 || ch == L'"' || ch == L'\'' || ch == L'<' || ch == L'>') return false;
    }

    /* 1. Если найден живой desktop-клиент (Telegram / AyuGram / 64Gram / ...) — передаём URI напрямую через "--" */
    std::wstring clientExe = findTelegramClientExe();
    if (!clientExe.empty()) {
        std::wstring args = L"-- \"" + uri + L"\"";
        if (openUnelevated(hwnd, clientExe, args)) {
            return true;
        }
    }

    /* 2. UWP/Store-обработчик (DelegateExecute) запускаем ТОЛЬКО без повышения прав через Explorer COM */
    std::wstring userChoice = readRegDefaultString(
        HKEY_CURRENT_USER,
        L"Software\\Microsoft\\Windows\\Shell\\Associations\\UrlAssociations\\tg\\UserChoice",
        L"ProgId");
    if (!userChoice.empty()) {
        std::wstring del = readRegDefaultString(
            HKEY_CURRENT_USER,
            L"Software\\Classes\\" + userChoice + L"\\shell\\open\\command",
            L"DelegateExecute");
        if (!del.empty()) {
            if (openUnelevated(hwnd, uri)) return true;
        }
    }

    return false;
}

void AppBackend::cleanupFirewallRulesSync() {
    const std::wstring netshPath = system32ToolPath(L"netsh.exe");
    if (netshPath.empty()) return;
    runHiddenProcess(netshPath, L"advfirewall firewall delete rule name=\"BypassDPI Telegram Proxy\"", 3000, nullptr);
    runHiddenProcess(netshPath, L"advfirewall firewall delete rule name=\"BypassDPI Telegram Proxy (UDP)\"", 3000, nullptr);
}

void AppBackend::configureFirewallAsync(bool enable, int port) {
    spawnBg([this, enable, port]() {
        std::lock_guard<std::mutex> lk(m_fwMutex);
        if (m_shuttingDown.load()) return;
        const std::wstring netshPath = system32ToolPath(L"netsh.exe");
        if (netshPath.empty()) return;
        runHiddenProcess(netshPath, L"advfirewall firewall delete rule name=\"BypassDPI Telegram Proxy\"", 5000, &m_shuttingDown);
        runHiddenProcess(netshPath, L"advfirewall firewall delete rule name=\"BypassDPI Telegram Proxy (UDP)\"", 5000, &m_shuttingDown);
        if (enable && !m_shuttingDown.load()) {
            const std::wstring portStr = std::to_wstring(port);
            /* Разрешаем входящие подключения из домашней подсети (remoteip=LocalSubnet) на ВСЕХ профилях
             * (profile=any: Private, Domain и Public — Windows 10/11 по умолчанию часто ставит домашний Wi-Fi в Public!). */
            std::wstring addTcp = L"advfirewall firewall add rule name=\"BypassDPI Telegram Proxy\" dir=in action=allow protocol=TCP localport=" +
                                  portStr + L" remoteip=LocalSubnet profile=any";
            DWORD tcpRc = runHiddenProcess(netshPath, addTcp, 5000, &m_shuttingDown);

            /* BDPI-048: входящий UDP для SOCKS5 UDP ASSOCIATE (звонки Telegram по Wi-Fi биндятся на эфемерный UDP-порт,
             * поэтому открываем UDP из LocalSubnet для самого BypassDPI.exe, а не только localport=1080). */
            wchar_t exeBuf[MAX_PATH] = {0};
            DWORD exeLen = GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
            std::wstring addUdp;
            if (exeLen > 0 && exeLen < MAX_PATH && !isReparsePointPath(std::wstring(exeBuf, exeLen))) {
                addUdp = L"advfirewall firewall add rule name=\"BypassDPI Telegram Proxy (UDP)\" dir=in action=allow protocol=UDP program=\"" +
                         std::wstring(exeBuf, exeLen) + L"\" remoteip=LocalSubnet profile=any";
            } else {
                addUdp = L"advfirewall firewall add rule name=\"BypassDPI Telegram Proxy (UDP)\" dir=in action=allow protocol=UDP localport=" +
                         portStr + L" remoteip=LocalSubnet profile=any";
            }
            DWORD udpRc = runHiddenProcess(netshPath, addUdp, 5000, &m_shuttingDown);
            if (tcpRc == 0 && udpRc == 0) {
                LOG_I("Windows Firewall: Telegram LAN proxy allowed on TCP:%d + UDP (LocalSubnet, all profiles)", port);
            } else {
                LOG_W("Windows Firewall: failed to update Telegram LAN rules (tcp=%lu, udp=%lu)",
                      static_cast<unsigned long>(tcpRc), static_cast<unsigned long>(udpRc));
            }
        }
    });
}

void AppBackend::startTelegramAsync(bool silent, bool configureFw) {
    if (m_tgBusy.exchange(true)) return;
    spawnBg([this, silent, configureFw]() {
        std::lock_guard<std::mutex> opLk(m_tgOpMutex);
        if (m_shuttingDown.load()) { m_tgBusy.store(false); return; }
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
        if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
    });
}

void AppBackend::stopTelegramAsync(bool clearAutoStart) {
    if (m_tgBusy.exchange(true)) return;
    spawnBg([this, clearAutoStart]() {
        std::lock_guard<std::mutex> opLk(m_tgOpMutex);
        engine_tg_proxy_stop();
        m_tgRunning.store(false);
        m_tgBusy.store(false);
        bool wasLan = false;
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            wasLan = m_cfg.tg_allow_lan;
            if (clearAutoStart) {
                m_cfg.tg_auto_start = false;
                saveConfigLocked();
            }
        }
        /* AUDIT-18: закрываем входящие правила брандмауэра сразу при остановке прокси */
        if (wasLan) {
            std::lock_guard<std::mutex> fwLk(m_fwMutex);
            cleanupFirewallRulesSync();
        }
        emitJson(json({ {"type", "tg_state"}, {"running", false}, {"error", ""} }).dump());
        if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
    });
}

void AppBackend::restartTelegramAsync(bool configureFw) {
    /* BDPI-010: атомарно сериализуем stop + start Telegram Proxy через m_tgOpMutex и m_tgBusy */
    if (m_tgBusy.exchange(true)) return;
    spawnBg([this, configureFw]() {
        std::lock_guard<std::mutex> opLk(m_tgOpMutex);
        engine_tg_proxy_stop();
        m_tgRunning.store(false);
        if (m_shuttingDown.load()) { m_tgBusy.store(false); return; }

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
            if (configureFw) configureFirewallAsync(lan, port);
            emitJson(json({ {"type", "tg_state"}, {"running", true}, {"error", ""} }).dump());
        } else {
            m_tgRunning.store(false);
            std::string err = (rc == -2)
                ? ("Port " + std::to_string(port) + " already in use")
                : ("Failed to restart Telegram WS Proxy (code " + std::to_string(rc) + ")");
            emitJson(json({ {"type", "tg_state"}, {"running", false}, {"error", err} }).dump());
        }
        if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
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
        rememberEvent(m_lastTgDcEvent, json({ {"type", "tg_dc_result"}, {"probes", arr} }).dump());
    });
}

void AppBackend::runDiagnosticsAsync() {
    if (m_diagRunning.exchange(true)) return;
    spawnBg([this]() {
        diagnostics_result_t res{};
        engine_run_diagnostics(&res);

        const char *hosts[] = { "discord.com", "gateway.discord.gg", "www.youtube.com", "instagram.com", "rutracker.org" };
        bool dnsSuspicious = false;
        std::string dnsSummary;
        for (int i = 0; i < 5; ++i) {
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
        rememberEvent(m_lastDiagEvent, json({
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

/* =========================================================================
 * System DNS-over-HTTPS (DoH) 1-Click Manager (Windows 10/11 netsh + backup)
 * ========================================================================= */

const DohProviderSpec *AppBackend::findDohProvider(const std::string &id) {
    static const DohProviderSpec kProviders[] = {
        { "cloudflare", "Cloudflare (1.1.1.1)",          "https://cloudflare-dns.com/dns-query", "cloudflare-dns.com", "1.1.1.1",        "1.0.0.1",        false },
        { "google",     "Google DNS (8.8.8.8)",          "https://dns.google/dns-query",         "dns.google",         "8.8.8.8",        "8.8.4.4",        false },
        { "quad9",      "Quad9 DNS (9.9.9.9)",           "https://dns.quad9.net/dns-query",      "dns.quad9.net",      "9.9.9.9",        "149.112.112.112",false },
        { "adguard",    "AdGuard DNS",                   "https://dns.adguard-dns.com/dns-query","dns.adguard-dns.com","94.140.14.14",   "94.140.15.15",   false },
        { "dnssb",      "DNS.SB",                        "https://doh.dns.sb/dns-query",         "doh.dns.sb",         "185.222.222.222","45.11.45.11",    false },
        { "geohide",    "GeoHide (AI Geo-Unblock)",      "https://geohide.ru/dns-query",         "geohide.ru",         "193.233.112.88", "159.194.200.33", true  },
        { "comss",      "Comss (AI Geo-Unblock)",        "https://dns.comss.one/dns-query",      "dns.comss.one",      "212.109.195.93", "83.220.169.155", true  },
        { "malw",       "Malw DNS (AI Geo-Unblock)",     "https://dns.malw.link/dns-query",      "dns.malw.link",      "179.254.166.171","164.5.224.81",   true  },
        { "xbox",       "Xbox-DNS (Gaming / Xbox Live)", "https://xbox-dns.ru/dns-query",        "xbox-dns.ru",        "111.88.96.54",   "111.88.96.55",   true  }
    };
    for (const auto &p : kProviders) {
        if (id == p.id) return &p;
    }
    return nullptr;
}

bool AppBackend::isValidIpv4Literal(const std::string &ip) {
    if (ip.empty() || ip.size() > 15) return false;
    for (char c : ip) {
        if (!((c >= '0' && c <= '9') || c == '.')) return false;
    }
    struct in_addr addr{};
    if (inet_pton(AF_INET, ip.c_str(), &addr) != 1) return false;
    uint32_t h = ntohl(addr.s_addr);
    /* Отклоняем 0.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 и multicast/broadcast */
    uint8_t first = static_cast<uint8_t>((h >> 24) & 0xFFu);
    if (first == 0 || first == 127 || first >= 224) return false;
    if (first == 169 && static_cast<uint8_t>((h >> 16) & 0xFFu) == 254) return false;
    return true;
}

bool AppBackend::isPhysicalInternetAdapter(uint32_t ifType, const std::wstring &desc, const std::wstring &friendly) {
    if (ifType != IF_TYPE_ETHERNET_CSMACD && ifType != IF_TYPE_IEEE80211) return false;
    auto hasSub = [](const std::wstring &hay, const wchar_t *needle) {
        std::wstring lo = hay;
        for (auto &c : lo) c = static_cast<wchar_t>(towlower(c));
        return lo.find(needle) != std::wstring::npos;
    };
    static const wchar_t *kVirtualMarkers[] = {
        L"xray", L"sing-box", L"wintun", L"wireguard", L"tap-windows", L"openvpn",
        L"vpn", L"vethernet", L"hyper-v", L"vmware", L"virtualbox", L"vbox",
        L"radmin", L"zerotier", L"tailscale", L"hamachi", L"loopback", L"tun", L"wwan"
    };
    for (const wchar_t *m : kVirtualMarkers) {
        if (hasSub(desc, m) || hasSub(friendly, m)) return false;
    }
    return true;
}

struct LiveAdapterInfo {
    uint32_t if_index = 0;
    std::string guid;
    std::string name;
    std::string current_dns;
    bool has_static_reg = false;
    std::string static_reg_servers;
};

static std::vector<LiveAdapterInfo> enumerateActivePhysicalAdapters() {
#ifdef BYPASSDPI_TEST_BUILD
    {
        AppBackend::TestAdaptersHook hook;
        {
            std::lock_guard<std::mutex> lk(g_testHookMutex);
            hook = g_testAdaptersHook;
        }
        if (hook) {
            std::vector<LiveAdapterInfo> mocked;
            for (const auto &t : hook()) {
                LiveAdapterInfo info{};
                info.if_index = t.if_index;
                info.guid = t.guid;
                info.name = t.name;
                info.current_dns = t.current_dns;
                info.has_static_reg = t.has_static_reg;
                info.static_reg_servers = t.static_reg_servers;
                mocked.push_back(std::move(info));
            }
            return mocked;
        }
    }
#endif
    std::vector<LiveAdapterInfo> out;
    ULONG bufLen = 32768;
    std::vector<uint8_t> buf(bufLen);
    ULONG flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
    ULONG rc = GetAdaptersAddresses(AF_INET, flags, nullptr,
                                    reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    if (rc == ERROR_BUFFER_OVERFLOW && bufLen <= 1024 * 1024) {
        buf.resize(bufLen);
        rc = GetAdaptersAddresses(AF_INET, flags, nullptr,
                                  reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()), &bufLen);
    }
    if (rc != NO_ERROR) return out;

    for (PIP_ADAPTER_ADDRESSES a = reinterpret_cast<PIP_ADAPTER_ADDRESSES>(buf.data()); a != nullptr; a = a->Next) {
        if (a->OperStatus != IfOperStatusUp) continue;
        if (a->IfIndex == 0 || a->FirstGatewayAddress == nullptr) continue;
        std::wstring desc = a->Description ? std::wstring(a->Description) : L"";
        std::wstring friendly = a->FriendlyName ? std::wstring(a->FriendlyName) : L"";
        if (!AppBackend::isPhysicalInternetAdapter(a->IfType, desc, friendly)) continue;

        LiveAdapterInfo info{};
        info.if_index = a->IfIndex;
        info.guid = a->AdapterName ? std::string(a->AdapterName) : "";
        info.name = AppBackend::wideToUtf8(friendly);

        /* Читаем текущие IPv4 DNS-серверы адаптера */
        for (PIP_ADAPTER_DNS_SERVER_ADDRESS d = a->FirstDnsServerAddress; d != nullptr; d = d->Next) {
            if (!d->Address.lpSockaddr || d->Address.lpSockaddr->sa_family != AF_INET) continue;
            char ipBuf[64] = {0};
            auto *sin = reinterpret_cast<struct sockaddr_in *>(d->Address.lpSockaddr);
            if (InetNtopA(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf))) {
                if (!info.current_dns.empty()) info.current_dns += ", ";
                info.current_dns += ipBuf;
            }
        }

        /* Проверяем реестр Tcpip\Parameters\Interfaces\<GUID>\NameServer для точного определения DHCP vs Static */
        if (!info.guid.empty()) {
            std::wstring subkey = L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\" +
                                  AppBackend::utf8ToWide(info.guid);
            std::wstring ns = readRegDefaultString(HKEY_LOCAL_MACHINE, subkey, L"NameServer");
            std::string nsUtf8 = trimStr(AppBackend::wideToUtf8(ns));
            if (!nsUtf8.empty()) {
                info.has_static_reg = true;
                info.static_reg_servers = nsUtf8;
            }
        }

        out.push_back(std::move(info));
    }
    return out;
}

static std::vector<std::string> resolveProviderIps(const DohProviderSpec *spec) {
    std::vector<std::string> ips;
    auto pushUnique = [&](const std::string &ip) {
        if (!AppBackend::isValidIpv4Literal(ip)) return;
        for (const auto &ex : ips) if (ex == ip) return;
        if (ips.size() < 2) ips.push_back(ip);
    };

    if (spec->resolve_live && spec->doh_host && spec->doh_host[0]) {
        WSADATA wsa{};
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            struct addrinfo hints{};
            hints.ai_family = AF_INET;
            hints.ai_socktype = SOCK_STREAM;
            struct addrinfo *res = nullptr;
            if (getaddrinfo(spec->doh_host, "443", &hints, &res) == 0 && res) {
                for (struct addrinfo *cur = res; cur != nullptr && ips.size() < 2; cur = cur->ai_next) {
                    if (cur->ai_family != AF_INET) continue;
                    char ipBuf[64] = {0};
                    auto *sin = reinterpret_cast<struct sockaddr_in *>(cur->ai_addr);
                    if (InetNtopA(AF_INET, &sin->sin_addr, ipBuf, sizeof(ipBuf))) {
                        uint32_t h = ntohl(sin->sin_addr.S_un.S_addr);
                        uint8_t o0 = static_cast<uint8_t>(h >> 24);
                        uint8_t o1 = static_cast<uint8_t>((h >> 16) & 0xFFu);
                        /* AUDIT-17: отсекаем RFC1918 (10/8, 172.16/12, 192.168/16), CGNAT (100.64/10),
                         * VPN TUN (198.18/15), loopback и link-local sinkhole-ответы провайдера */
                        bool isPrivateOrSpecial = (o0 == 10) ||
                                                  (o0 == 172 && o1 >= 16 && o1 <= 31) ||
                                                  (o0 == 192 && o1 == 168) ||
                                                  (o0 == 100 && (o1 & 0xC0u) == 64u) ||
                                                  (o0 == 198 && (o1 & 0xFEu) == 18u);
                        if (!isPrivateOrSpecial) {
                            pushUnique(std::string(ipBuf));
                        }
                    }
                }
                freeaddrinfo(res);
            }
            WSACleanup();
        }
    }
    if (spec->primary_ip && spec->primary_ip[0]) pushUnique(spec->primary_ip);
    if (spec->secondary_ip && spec->secondary_ip[0]) pushUnique(spec->secondary_ip);
    return ips;
}

void AppBackend::emitDohState(const std::string &errorMsg, const std::string &toastKey,
                              const std::string &toastLevel) {
    std::string activeId, lastId, dohMode;
    bool hasBackup = false;
    {
        std::lock_guard<std::mutex> lk(m_cfgMutex);
        activeId = m_cfg.doh_active_id;
        lastId = m_cfg.doh_last_id;
        dohMode = m_cfg.doh_mode;
        hasBackup = !m_cfg.doh_backup.empty();
    }
    auto adapters = enumerateActivePhysicalAdapters();
    std::string adapterName, currentDns;
    if (!adapters.empty()) {
        adapterName = adapters[0].name;
        currentDns = adapters[0].current_dns;
        if (adapters.size() > 1) {
            adapterName += " (+" + std::to_string(adapters.size() - 1) + ")";
        }
    }
    const DohProviderSpec *spec = findDohProvider(activeId);
    emitJson(json({
        {"type", "doh_state"},
        {"active_id", activeId},
        {"active_name", spec ? std::string(spec->name) : std::string()},
        {"last_id", lastId},
        {"mode", dohMode},
        {"busy", m_dohBusy.load()},
        {"has_backup", hasBackup},
        {"adapter_name", adapterName},
        {"current_dns", currentDns},
        {"error", errorMsg}
    }).dump());
    if (!toastKey.empty()) {
        std::string lvl = !toastLevel.empty() ? toastLevel : (errorMsg.empty() ? "ok" : "err");
        emitJson(json({ {"type", "toast"}, {"level", lvl}, {"msg", toastKey} }).dump());
    }
}

void AppBackend::applySystemDohAsync(const std::string &providerId) {
    const DohProviderSpec *spec = findDohProvider(providerId);
    if (!spec) {
        emitDohState("Unknown DoH provider", "doh_err", "err");
        return;
    }
    if (m_dohBusy.exchange(true)) return;
    emitDohState();

    spawnBg([this, providerId, spec]() {
        std::lock_guard<std::mutex> opLk(m_dohMutex);
        auto finish = [&](const std::string &err, const std::string &toast, const std::string &lvl = "") {
            m_dohBusy.store(false);
            emitDohState(err, toast, lvl);
        };

        const std::wstring netsh = system32ToolPath(L"netsh.exe");
        const std::wstring ipcfg = system32ToolPath(L"ipconfig.exe");
        if (netsh.empty()) { finish("netsh.exe not found", "doh_err", "err"); return; }

        auto adapters = enumerateActivePhysicalAdapters();
        if (adapters.empty()) {
            LOG_W("System DoH: no active physical Ethernet/Wi-Fi adapters found");
            finish("no_adapter", "doh_no_adapter", "err");
            return;
        }

        auto ips = resolveProviderIps(spec);
        if (ips.empty()) {
            LOG_E("System DoH: failed to resolve IPv4 for %s", spec->name);
            finish("resolve_failed", "doh_err", "err");
            return;
        }

        /* AUDIT-17 + Codex-01: транзакционно сохраняем бэкап (добавляя новые адаптеры) и активный ID/IP ДО вызова netsh.
         * Если запись config.json не удалась — откатываем состояние в памяти и НЕ вызываем netsh вообще! */
        std::vector<std::string> prevAppliedIps;
        std::string prevActiveId, prevLastId, prevMode;
        std::vector<DohAdapterBackup> prevBackup;
        bool backupSaved = false;
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            prevAppliedIps = m_cfg.doh_applied_ips;
            prevActiveId = m_cfg.doh_active_id;
            prevLastId = m_cfg.doh_last_id;
            prevMode = m_cfg.doh_mode;
            prevBackup = m_cfg.doh_backup;
            for (const auto &a : adapters) {
                bool exists = false;
                for (const auto &ex : m_cfg.doh_backup) {
                    if (ex.if_index == a.if_index) { exists = true; break; }
                }
                if (!exists && m_cfg.doh_backup.size() < 16) {
                    DohAdapterBackup b{};
                    b.if_index = a.if_index;
                    b.guid = a.guid;
                    b.name = a.name;
                    b.was_static = a.has_static_reg;
                    b.prev_servers = a.static_reg_servers;
                    m_cfg.doh_backup.push_back(std::move(b));
                }
            }
            m_cfg.doh_active_id = providerId;
            m_cfg.doh_last_id = providerId;
            m_cfg.doh_applied_ips = ips;
            m_cfg.doh_mode = "doh";
            backupSaved = saveConfigLocked();
            if (!backupSaved) {
                m_cfg.doh_backup = std::move(prevBackup);
                m_cfg.doh_active_id = std::move(prevActiveId);
                m_cfg.doh_last_id = std::move(prevLastId);
                m_cfg.doh_applied_ips = std::move(prevAppliedIps);
                m_cfg.doh_mode = std::move(prevMode);
            }
        }
        if (!backupSaved) {
            LOG_E("System DoH: aborted before netsh — failed to persist DNS backup into config.json");
            finish("config_save_failed", "save_err", "err");
            return;
        }

        /* 0. Удаляем старые правила шифрования DoH, чтобы избежать конфликтов при смене провайдера */
        for (const auto &oldIp : prevAppliedIps) {
            if (isValidIpv4Literal(oldIp)) {
                runHiddenProcess(netsh, L"dns delete encryption server=" + utf8ToWide(oldIp), 4000, &m_shuttingDown);
            }
        }

        /* 1. Регистрируем шифрованный DoH-шаблон в Windows (auto-upgrade=yes, udpfallback=no) */
        std::wstring wTemplate = utf8ToWide(spec->doh_url);
        int encOk = 0;
        for (const auto &ip : ips) {
            std::wstring wIp = utf8ToWide(ip);
            runHiddenProcess(netsh, L"dns delete encryption server=" + wIp, 4000, &m_shuttingDown);
            std::wstring args = L"dns add encryption server=" + wIp +
                                L" dohtemplate=" + wTemplate +
                                L" autoupgrade=yes udpfallback=no";
            DWORD rc = runHiddenProcess(netsh, args, 6000, &m_shuttingDown);
            if (rc == 0) ++encOk;
        }

        /* 2. Назначаем DNS-серверы на все активные физические адаптеры по числовому IfIndex */
        int appliedAdapters = 0;
        int fullAdapters = 0;
        for (const auto &a : adapters) {
            if (m_shuttingDown.load()) break;
            std::wstring wIdx = std::to_wstring(a.if_index);
            std::wstring setArgs = L"interface ipv4 set dnsservers name=" + wIdx +
                                   L" source=static address=" + utf8ToWide(ips[0]) + L" validate=no";
            DWORD rc = runHiddenProcess(netsh, setArgs, 6000, &m_shuttingDown);
            if (rc == 0) {
                ++appliedAdapters;
                bool secondaryOk = true;
                if (ips.size() > 1) {
                    std::wstring addArgs = L"interface ipv4 add dnsservers name=" + wIdx +
                                           L" address=" + utf8ToWide(ips[1]) + L" index=2 validate=no";
                    if (runHiddenProcess(netsh, addArgs, 6000, &m_shuttingDown) != 0) {
                        secondaryOk = false;
                    }
                }
                if (secondaryOk) ++fullAdapters;
            }
        }

        if (!ipcfg.empty() && !m_shuttingDown.load()) {
            runHiddenProcess(ipcfg, L"/flushdns", 4000, &m_shuttingDown);
        }

        if (appliedAdapters == 0) {
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.doh_active_id.clear();
                m_cfg.doh_mode.clear();
                m_cfg.doh_applied_ips.clear();
                saveConfigLocked();
            }
            LOG_E("System DoH: netsh failed to apply DNS (requires Administrator privileges)");
            finish("netsh_failed", "doh_err", "err");
            return;
        }

        /* Codex-04: не сообщаем «DoH включён», если регистрация DoH-шифрования не прошла или прошла частично */
        std::string mode = "doh";
        std::string errStatus;
        std::string toastKey = "doh_enabled";
        std::string toastLvl = "ok";
        if (encOk == 0) {
            mode = "plain_fallback";
            errStatus = "plain_dns_fallback";
            toastKey = "doh_plain_fallback";
            toastLvl = "warn";
            LOG_W("System DoH: DNS servers set (%s) on %d adapter(s), BUT netsh DoH encryption failed (0/%zu) — running plain DNS fallback",
                  spec->name, appliedAdapters, ips.size());
        } else if (encOk < static_cast<int>(ips.size()) || fullAdapters < static_cast<int>(adapters.size())) {
            mode = "partial";
            errStatus = "partial_doh";
            toastKey = "doh_partial";
            toastLvl = "warn";
            LOG_W("System DoH: partially enabled %s (%d/%zu DoH encryption rules, %d/%zu adapters fully configured)",
                  spec->name, encOk, ips.size(), fullAdapters, adapters.size());
        } else {
            LOG_S("System DoH enabled: %s (%s%s%s) on %d adapter(s), DoH encryption=ON (%d/%zu)",
                  spec->name, ips[0].c_str(), ips.size() > 1 ? ", " : "", ips.size() > 1 ? ips[1].c_str() : "",
                  appliedAdapters, encOk, ips.size());
        }
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            m_cfg.doh_mode = mode;
            saveConfigLocked();
        }
        finish(errStatus, toastKey, toastLvl);
#ifdef BYPASSDPI_TEST_BUILD
        bool hasTestHook = false;
        {
            std::lock_guard<std::mutex> lk(g_testHookMutex);
            hasTestHook = static_cast<bool>(g_testProcessHook);
        }
        if (!hasTestHook) runDiagnosticsAsync();
#else
        runDiagnosticsAsync();
#endif
    });
}

void AppBackend::restoreSystemDohAsync() {
    if (m_dohBusy.exchange(true)) return;
    emitDohState();

    spawnBg([this]() {
        std::lock_guard<std::mutex> opLk(m_dohMutex);
        auto finish = [&](const std::string &err, const std::string &toast, const std::string &lvl = "") {
            m_dohBusy.store(false);
            emitDohState(err, toast, lvl);
        };

        const std::wstring netsh = system32ToolPath(L"netsh.exe");
        const std::wstring ipcfg = system32ToolPath(L"ipconfig.exe");
        if (netsh.empty()) { finish("netsh.exe not found", "doh_err", "err"); return; }

        std::vector<DohAdapterBackup> targets;
        std::vector<std::string> appliedIps;
        std::string activeId;
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            targets = m_cfg.doh_backup;
            appliedIps = m_cfg.doh_applied_ips;
            activeId = m_cfg.doh_active_id;
        }
        if (appliedIps.empty() && !activeId.empty()) {
            if (const DohProviderSpec *sp = findDohProvider(activeId)) {
                if (sp->primary_ip && sp->primary_ip[0]) appliedIps.emplace_back(sp->primary_ip);
                if (sp->secondary_ip && sp->secondary_ip[0]) appliedIps.emplace_back(sp->secondary_ip);
            }
        }

        /* Codex-03: без сохранённого doh_backup НЕ переводим адаптеры принудительно на DHCP
         * (чтобы не сломать ручные/корпоративные статические DNS). Для DHCP есть отдельное действие doh_reset_dhcp. */
        if (targets.empty()) {
            for (const auto &ip : appliedIps) {
                if (isValidIpv4Literal(ip)) {
                    runHiddenProcess(netsh, L"dns delete encryption server=" + utf8ToWide(ip), 4000, &m_shuttingDown);
                }
            }
            if (!activeId.empty() || !appliedIps.empty()) {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.doh_active_id.clear();
                m_cfg.doh_mode.clear();
                m_cfg.doh_applied_ips.clear();
                saveConfigLocked();
            }
            LOG_W("System DoH: restore requested without saved DNS backup — adapter DNS settings left untouched");
            finish("no_backup", "doh_no_backup", "warn");
            return;
        }

        int restored = 0;
        std::unordered_set<uint32_t> restoredIndices;
        std::vector<std::string> failedAdapterNames;
        for (const auto &t : targets) {
            if (m_shuttingDown.load()) break;
            std::wstring wIdx = std::to_wstring(t.if_index);
            bool okAdapter = false;
            if (!t.was_static || t.prev_servers.empty()) {
                okAdapter = (runHiddenProcess(netsh, L"interface ipv4 set dnsservers name=" + wIdx + L" source=dhcp", 6000, &m_shuttingDown) == 0);
            } else {
                std::vector<std::string> prevIps;
                std::string tok;
                for (size_t i = 0; i <= t.prev_servers.size(); ++i) {
                    char c = (i < t.prev_servers.size()) ? t.prev_servers[i] : ',';
                    if (c == ',' || c == ';' || std::isspace(static_cast<unsigned char>(c))) {
                        if (!tok.empty() && isValidIpv4Literal(tok)) prevIps.push_back(tok);
                        tok.clear();
                    } else {
                        tok.push_back(c);
                    }
                }
                if (prevIps.empty()) {
                    okAdapter = (runHiddenProcess(netsh, L"interface ipv4 set dnsservers name=" + wIdx + L" source=dhcp", 6000, &m_shuttingDown) == 0);
                } else if (runHiddenProcess(netsh, L"interface ipv4 set dnsservers name=" + wIdx +
                                            L" source=static address=" + utf8ToWide(prevIps[0]) + L" validate=no",
                                            6000, &m_shuttingDown) == 0) {
                    /* Codex-02: считаем адаптер полностью восстановленным ТОЛЬКО если восстановлены ВСЕ прежние DNS (primary + secondary) */
                    okAdapter = true;
                    for (size_t idx = 1; idx < prevIps.size() && idx < 4; ++idx) {
                        if (runHiddenProcess(netsh, L"interface ipv4 add dnsservers name=" + wIdx +
                                             L" address=" + utf8ToWide(prevIps[idx]) +
                                             L" index=" + std::to_wstring(idx + 1) + L" validate=no",
                                             6000, &m_shuttingDown) != 0) {
                            okAdapter = false;
                        }
                    }
                }
            }
            if (okAdapter) {
                ++restored;
                restoredIndices.insert(t.if_index);
            } else {
                failedAdapterNames.push_back(t.name.empty() ? ("IfIndex " + std::to_string(t.if_index)) : t.name);
            }
        }

        /* AUDIT-17: удаляем добавленные DoH encryption-записи, чтобы не оставлять их навсегда в Windows */
        for (const auto &ip : appliedIps) {
            if (isValidIpv4Literal(ip)) {
                runHiddenProcess(netsh, L"dns delete encryption server=" + utf8ToWide(ip), 4000, &m_shuttingDown);
            }
        }

        if (!ipcfg.empty() && !m_shuttingDown.load()) {
            runHiddenProcess(ipcfg, L"/flushdns", 4000, &m_shuttingDown);
        }

        /* Codex-02: удаляем из doh_backup ТОЛЬКО полностью восстановленные адаптеры;
         * при частичном откате сохраняем оставшийся бэкап и НЕ обнуляем активный статус полностью. */
        size_t remainingCount = 0;
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            std::vector<DohAdapterBackup> remaining;
            for (const auto &b : m_cfg.doh_backup) {
                if (restoredIndices.find(b.if_index) == restoredIndices.end()) {
                    remaining.push_back(b);
                }
            }
            remainingCount = remaining.size();
            m_cfg.doh_backup = std::move(remaining);
            if (remainingCount == 0) {
                m_cfg.doh_active_id.clear();
                m_cfg.doh_mode.clear();
                m_cfg.doh_applied_ips.clear();
            }
            saveConfigLocked();
        }

        if (restored == 0 && remainingCount > 0) {
            std::string names;
            for (size_t i = 0; i < failedAdapterNames.size(); ++i) {
                if (i) names += ", ";
                names += failedAdapterNames[i];
            }
            LOG_E("System DoH: failed to restore DNS settings on %s (backup preserved)", names.c_str());
            finish("restore_failed: " + names, "doh_err", "err");
            return;
        }
        if (remainingCount > 0) {
            std::string names;
            for (size_t i = 0; i < failedAdapterNames.size(); ++i) {
                if (i) names += ", ";
                names += failedAdapterNames[i];
            }
            LOG_W("System DoH: partially restored (%d adapter(s) ok), backup preserved for: %s", restored, names.c_str());
            finish("partial_restore: " + names, "doh_restore_partial", "warn");
            return;
        }

        LOG_I("System DoH disabled — original DNS settings restored on %d adapter(s)", restored);
        finish("", "doh_restored", "ok");
#ifdef BYPASSDPI_TEST_BUILD
        bool hasTestHook = false;
        {
            std::lock_guard<std::mutex> lk(g_testHookMutex);
            hasTestHook = static_cast<bool>(g_testProcessHook);
        }
        if (!hasTestHook) runDiagnosticsAsync();
#else
        runDiagnosticsAsync();
#endif
    });
}

void AppBackend::resetDnsToDhcpAsync() {
    if (m_dohBusy.exchange(true)) return;
    emitDohState();

    spawnBg([this]() {
        std::lock_guard<std::mutex> opLk(m_dohMutex);
        auto finish = [&](const std::string &err, const std::string &toast, const std::string &lvl = "") {
            m_dohBusy.store(false);
            emitDohState(err, toast, lvl);
        };

        const std::wstring netsh = system32ToolPath(L"netsh.exe");
        const std::wstring ipcfg = system32ToolPath(L"ipconfig.exe");
        if (netsh.empty()) { finish("netsh.exe not found", "doh_err", "err"); return; }

        auto adapters = enumerateActivePhysicalAdapters();
        if (adapters.empty()) {
            finish("no_adapter", "doh_no_adapter", "err");
            return;
        }

        std::vector<std::string> appliedIps;
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            appliedIps = m_cfg.doh_applied_ips;
        }

        int resetOk = 0;
        std::string names;
        for (const auto &a : adapters) {
            if (m_shuttingDown.load()) break;
            std::wstring wIdx = std::to_wstring(a.if_index);
            if (runHiddenProcess(netsh, L"interface ipv4 set dnsservers name=" + wIdx + L" source=dhcp", 6000, &m_shuttingDown) == 0) {
                ++resetOk;
                if (!names.empty()) names += ", ";
                names += a.name;
            }
        }
        for (const auto &ip : appliedIps) {
            if (isValidIpv4Literal(ip)) {
                runHiddenProcess(netsh, L"dns delete encryption server=" + utf8ToWide(ip), 4000, &m_shuttingDown);
            }
        }
        if (!ipcfg.empty() && !m_shuttingDown.load()) {
            runHiddenProcess(ipcfg, L"/flushdns", 4000, &m_shuttingDown);
        }
        if (resetOk == 0) {
            LOG_E("System DoH: explicit DHCP reset failed");
            finish("dhcp_reset_failed", "doh_err", "err");
            return;
        }
        {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            m_cfg.doh_active_id.clear();
            m_cfg.doh_mode.clear();
            m_cfg.doh_applied_ips.clear();
            m_cfg.doh_backup.clear();
            saveConfigLocked();
        }
        LOG_I("System DNS explicitly reset to DHCP on %d adapter(s): %s", resetOk, names.c_str());
        finish("", "doh_dhcp_reset", "ok");
    });
}

/* =========================================================================
 * Auto-Update from GitHub Releases (silent check + SHA-256 verification)
 * ========================================================================= */

const char *AppBackend::appVersionString() {
    return "3.2.3";
}

static bool parseSemVerTriplet(const std::string &s, int out[3]) {
    out[0] = out[1] = out[2] = 0;
    size_t i = 0;
    while (i < s.size() && std::isspace(static_cast<unsigned char>(s[i]))) ++i;
    if (i < s.size() && (s[i] == 'v' || s[i] == 'V')) ++i;
    if (i >= s.size() || !std::isdigit(static_cast<unsigned char>(s[i]))) return false;
    int part = 0;
    while (i < s.size() && part < 3) {
        if (!std::isdigit(static_cast<unsigned char>(s[i]))) break;
        int val = 0;
        while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i]))) {
            val = (std::min)(999999, val * 10 + (s[i] - '0'));
            ++i;
        }
        out[part++] = val;
        if (i < s.size() && s[i] == '.') ++i;
        else break;
    }
    return part > 0;
}

int AppBackend::compareSemVer(const std::string &a, const std::string &b) {
    int va[3]{}, vb[3]{};
    if (!parseSemVerTriplet(a, va) || !parseSemVerTriplet(b, vb)) return 0;
    for (int i = 0; i < 3; ++i) {
        if (va[i] < vb[i]) return -1;
        if (va[i] > vb[i]) return 1;
    }
    return 0;
}

static bool isHex64(const std::string &s) {
    if (s.size() != 64) return false;
    for (char c : s) {
        if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    }
    return true;
}

std::string AppBackend::extractExpectedSha256(const std::string &digestField, const std::string &releaseBody,
                                              const std::string &assetName) {
    /* 1. Официальное поле GitHub API asset.digest ("sha256:<64hex>") */
    std::string d = lowerStr(trimStr(digestField));
    if (d.rfind("sha256:", 0) == 0) {
        std::string h = d.substr(7);
        if (isHex64(h)) return h;
    } else if (isHex64(d)) {
        return d;
    }

    /* 2. Поиск 64-значного SHA-256 в описании релиза (предпочтительно рядом с именем архива) */
    auto findHexIn = [](const std::string &txt, size_t startPos) -> std::string {
        for (size_t i = startPos; i + 64 <= txt.size(); ++i) {
            if (i > 0 && std::isalnum(static_cast<unsigned char>(txt[i - 1]))) continue;
            bool ok = true;
            for (size_t k = 0; k < 64; ++k) {
                if (!std::isxdigit(static_cast<unsigned char>(txt[i + k]))) { ok = false; break; }
            }
            if (!ok) continue;
            if (i + 64 < txt.size() && std::isalnum(static_cast<unsigned char>(txt[i + 64]))) continue;
            return lowerStr(txt.substr(i, 64));
        }
        return {};
    };

    /* AUDIT-10: если передано assetName, ищем SHA-256 строго в строке с этим именем файла */
    if (!assetName.empty()) {
        std::istringstream iss(releaseBody);
        std::string line;
        while (std::getline(iss, line)) {
            if (line.find(assetName) != std::string::npos) {
                std::string nearHex = findHexIn(line, 0);
                if (!nearHex.empty()) return nearHex;
            }
        }
        return {};
    }
    return findHexIn(releaseBody, 0);
}

bool AppBackend::isAllowedReleaseDownloadUrl(const std::string &url) {
    static const char *kPrefix = "https://github.com/Vova84848/BypassDPI/releases/download/";
    if (url.rfind(kPrefix, 0) != 0) return false;
    if (url.size() <= std::strlen(kPrefix) || url.size() > 512) return false;
    /* AUDIT-10: запрещаем path traversal ('..', '%', '\') и query/fragment ('?', '#') */
    if (url.find("..") != std::string::npos) return false;
    for (char c : url) {
        if (static_cast<unsigned char>(c) <= 0x20 ||
            c == '"' || c == '\'' || c == '<' || c == '>' || c == '@' ||
            c == '\\' || c == '%' || c == '?' || c == '#') {
            return false;
        }
    }
    return true;
}

void AppBackend::emitUpdateState(const std::string &status, const std::string &errorMsg) {
    bool avail = false;
    std::string tag, relUrl, sha;
    {
        std::lock_guard<std::mutex> lk(m_updateMutex);
        avail = m_updateAvailable;
        tag = m_updateLatestTag;
        relUrl = m_updateReleaseUrl;
        sha = m_updateExpectedSha256;
    }
    emitJson(json({
        {"type", "update_state"},
        {"available", avail},
        {"current_version", appVersionString()},
        {"latest_version", tag},
        {"release_url", relUrl},
        {"has_sha256", !sha.empty()},
        {"busy", m_updateBusy.load()},
        {"status", status},
        {"error", errorMsg}
    }).dump());
}

void AppBackend::checkUpdateAsync(bool silent) {
    if (m_updateBusy.exchange(true)) return;
    if (!silent) emitUpdateState("checking");

    spawnBg([this, silent]() {
        auto done = [&](const std::string &st, const std::string &err, const std::string &toastKey) {
            m_updateBusy.store(false);
            emitUpdateState(st, err);
            if (!toastKey.empty()) {
                emitJson(json({ {"type", "toast"}, {"level", err.empty() ? "ok" : "err"}, {"msg", toastKey} }).dump());
            }
        };

        if (silent) {
            /* Даём окну и сети 2.5с на старт, не дёргаем сеть во время запуска */
            for (int i = 0; i < 25 && !m_shuttingDown.load(); ++i) Sleep(100);
        }
        if (m_shuttingDown.load()) { m_updateBusy.store(false); return; }

        if (!m_shuttingDown.load()) engine_reset_http_cancel();
        char *buf = nullptr;
        size_t len = 0;
        int ok = engine_http_get_text("https://api.github.com/repos/Vova84848/BypassDPI/releases/latest",
                                      10000, &buf, &len);
        if (!ok || !buf || len == 0) {
            if (buf) engine_free_buf(buf);
            if (!silent) done("error", "network_failed", "upd_check_err");
            else m_updateBusy.store(false);
            return;
        }
        std::string raw(buf, len);
        engine_free_buf(buf);

        try {
            json j = json::parse(raw);
            if (!j.is_object()) {
                if (!silent) done("error", "invalid_json", "upd_check_err");
                else m_updateBusy.store(false);
                return;
            }
            std::string tag = j.value("tag_name", "");
            std::string htmlUrl = j.value("html_url", "https://github.com/Vova84848/BypassDPI/releases");
            std::string body = j.value("body", "");
            std::string dlUrl, assetName, digest, sumsUrl;

            if (j.contains("assets") && j["assets"].is_array()) {
                for (const auto &a : j["assets"]) {
                    if (!a.is_object()) continue;
                    std::string nm = a.value("name", "");
                    std::string lo = lowerStr(nm);
                    if (dlUrl.empty() && lo.rfind("bypassdpi", 0) == 0 && lo.size() > 4 &&
                        lo.substr(lo.size() - 4) == ".zip") {
                        assetName = nm;
                        dlUrl = a.value("browser_download_url", "");
                        if (a.contains("digest") && a["digest"].is_string()) {
                            digest = a["digest"].get<std::string>();
                        }
                    } else if (lo == "sha256sums.txt") {
                        sumsUrl = a.value("browser_download_url", "");
                    }
                }
            }

            std::string expSha = extractExpectedSha256(digest, body, assetName);
            /* AUDIT-10: если asset.digest отсутствует, подтягиваем SHA256SUMS.txt со строгим матчем имени архива */
            if (expSha.empty() && !assetName.empty() && isAllowedReleaseDownloadUrl(sumsUrl)) {
                char *sbuf = nullptr;
                size_t slen = 0;
                if (engine_http_get_text(sumsUrl.c_str(), 8000, &sbuf, &slen) && sbuf && slen > 0) {
                    expSha = extractExpectedSha256("", std::string(sbuf, slen), assetName);
                }
                if (sbuf) engine_free_buf(sbuf);
            }
            bool newer = (!tag.empty() && compareSemVer(tag, appVersionString()) > 0);
            if (!isAllowedReleaseDownloadUrl(dlUrl)) dlUrl.clear();
            if (!isAllowedExternalUrl(htmlUrl)) htmlUrl = "https://github.com/Vova84848/BypassDPI/releases";

            {
                std::lock_guard<std::mutex> lk(m_updateMutex);
                m_updateAvailable = newer;
                m_updateLatestTag = tag;
                m_updateReleaseUrl = htmlUrl;
                m_updateDownloadUrl = newer ? dlUrl : std::string();
                m_updateAssetName = newer ? assetName : std::string();
                m_updateExpectedSha256 = newer ? expSha : std::string();
            }

            if (newer) {
                LOG_I("Update available: %s (current: v%s, sha256=%s)",
                      tag.c_str(), appVersionString(), expSha.empty() ? "none" : "present");
                done("available", "", silent ? "" : "upd_available");
            } else {
                done("up_to_date", "", silent ? "" : "upd_latest");
            }
        } catch (...) {
            if (!silent) done("error", "parse_failed", "upd_check_err");
            else m_updateBusy.store(false);
        }
    });
}

void AppBackend::downloadAndApplyUpdateAsync() {
    if (m_updateBusy.exchange(true)) return;
    emitUpdateState("downloading");

    spawnBg([this]() {
        auto fail = [&](const std::string &st, const std::string &err, const std::string &toastKey) {
            m_updateBusy.store(false);
            emitUpdateState(st, err);
            emitJson(json({ {"type", "toast"}, {"level", "err"}, {"msg", toastKey} }).dump());
        };

        bool avail = false;
        std::string dlUrl, relUrl, assetName, expectedSha, tag;
        {
            std::lock_guard<std::mutex> lk(m_updateMutex);
            avail = m_updateAvailable;
            dlUrl = m_updateDownloadUrl;
            relUrl = m_updateReleaseUrl;
            assetName = m_updateAssetName;
            expectedSha = m_updateExpectedSha256;
            tag = m_updateLatestTag;
        }

        /* AUDIT-10: строгая защита от Downgrade-атаки — обновляемся только если новая версия > текущей */
        if (!avail || tag.empty() || compareSemVer(tag, appVersionString()) <= 0) {
            fail("up_to_date", "not_newer", "upd_latest");
            return;
        }

        if (!isAllowedReleaseDownloadUrl(dlUrl) || expectedSha.size() != 64) {
            /* Без верифицированного SHA-256 не применяем автообновление — открываем официальную страницу релиза */
            if (isAllowedExternalUrl(relUrl)) openUnelevated(m_hwnd, utf8ToWide(relUrl));
            fail("manual_only", "missing_sha256", "upd_open_page");
            return;
        }

        /* AUDIT-02: staging обновлений строго в Admin/SYSTEM-only каталоге %ProgramData%\BypassDPI\updates
         * (исключает TOCTOU и подмену ZIP / apply_update.cmd процессами Medium-integrity). */
        std::wstring adminRoot = secureAdminDataDirW();
        if (adminRoot.empty()) {
            fail("error", "acl_dir_failed", "upd_err");
            return;
        }
        std::wstring updDir = adminRoot + L"\\updates";
        if (!ensureAdminOnlyDirW(updDir)) {
            fail("error", "reparse_point", "upd_err");
            return;
        }

        std::string safeName = "BypassDPI_update.zip";
        std::wstring zipPath = updDir + L"\\" + utf8ToWide(safeName);
        if (isReparsePointPath(zipPath)) {
            fail("error", "reparse_point", "upd_err");
            return;
        }

        engine_reset_http_cancel();
        char actualSha[80] = {0};
        LOG_I("Downloading update %s from GitHub Releases...", tag.c_str());
        int ok = engine_http_download_file(dlUrl.c_str(), zipPath.c_str(), 30000,
                                           64u * 1024u * 1024u, actualSha, sizeof(actualSha));
        if (!ok || actualSha[0] == '\0') {
            DeleteFileW(zipPath.c_str());
            LOG_E("Update download failed");
            fail("error", "download_failed", "upd_err");
            return;
        }

        if (lowerStr(std::string(actualSha)) != lowerStr(expectedSha)) {
            DeleteFileW(zipPath.c_str());
            LOG_E("SECURITY: Update SHA-256 mismatch! expected=%s actual=%s — deleted!",
                  expectedSha.c_str(), actualSha);
            fail("sha_mismatch", "sha256_mismatch", "upd_sha_fail");
            return;
        }

        /* AUDIT-10: валидация всех записей ZIP против Zip Slip (.., / , \, :, symlinks) ДО tar.exe */
        if (!validateZipEntriesNoTraversal(zipPath)) {
            DeleteFileW(zipPath.c_str());
            LOG_E("SECURITY: Update ZIP rejected due to unsafe archive entry paths!");
            fail("error", "zip_slip_blocked", "upd_err");
            return;
        }

        LOG_S("Update %s verified! SHA-256 matches (%s)", tag.c_str(), actualSha);
        emitUpdateState("extracting");

        /* Распаковываем проверенный ZIP через встроенный System32\tar.exe */
        std::wstring stageDir = updDir + L"\\staged";
        const std::wstring cmdExe = system32ToolPath(L"cmd.exe");
        const std::wstring tarExe = system32ToolPath(L"tar.exe");
        if (cmdExe.empty() || tarExe.empty() || isReparsePointPath(stageDir)) {
            fail("error", "stage_failed", "upd_err");
            return;
        }

        runHiddenProcess(cmdExe, L"/c rmdir /s /q \"" + stageDir + L"\"", 5000, &m_shuttingDown);
        if (!ensureAdminOnlyDirW(stageDir)) {
            fail("error", "stage_acl_failed", "upd_err");
            return;
        }
        DWORD tarRc = runHiddenProcess(tarExe, L"-xf \"" + zipPath + L"\" -C \"" + stageDir + L"\"", 15000, &m_shuttingDown);
        if (tarRc != 0) {
            LOG_W("tar.exe extraction failed (rc=%lu)", (unsigned long)tarRc);
            fail("error", "extract_failed", "upd_err");
            return;
        }

        /* Ищем папку с BypassDPI.exe внутри распакованного архива (корень или 1 уровень вложенности) */
        std::wstring payloadDir = stageDir;
        if (GetFileAttributesW((payloadDir + L"\\BypassDPI.exe").c_str()) == INVALID_FILE_ATTRIBUTES) {
            WIN32_FIND_DATAW fd{};
            HANDLE hf = FindFirstFileW((stageDir + L"\\*").c_str(), &fd);
            if (hf != INVALID_HANDLE_VALUE) {
                do {
                    if ((fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) &&
                        !(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
                        wcscmp(fd.cFileName, L".") != 0 && wcscmp(fd.cFileName, L"..") != 0) {
                        std::wstring cand = stageDir + L"\\" + fd.cFileName;
                        if (GetFileAttributesW((cand + L"\\BypassDPI.exe").c_str()) != INVALID_FILE_ATTRIBUTES) {
                            payloadDir = cand;
                            break;
                        }
                    }
                } while (FindNextFileW(hf, &fd));
                FindClose(hf);
            }
        }

        if (GetFileAttributesW((payloadDir + L"\\BypassDPI.exe").c_str()) == INVALID_FILE_ATTRIBUTES) {
            LOG_E("Verified archive does not contain BypassDPI.exe");
            fail("error", "invalid_archive", "upd_err");
            return;
        }

        wchar_t exeBuf[MAX_PATH] = {0};
        DWORD elen = GetModuleFileNameW(nullptr, exeBuf, MAX_PATH);
        std::wstring exeFull(exeBuf, elen);
        size_t sl = exeFull.find_last_of(L"\\/");
        std::wstring exeDir = (sl != std::wstring::npos) ? exeFull.substr(0, sl) : L".";

        bool svcInst = false, svcRun = false;
        BypassService::queryStatus(svcInst, svcRun);
        std::wstring svcBinDir = svcInst ? BypassService::queryInstalledBinDirW() : std::wstring();
        bool separateSvcBin = !svcBinDir.empty() && _wcsicmp(svcBinDir.c_str(), exeDir.c_str()) != 0 &&
                              !isReparsePointPath(svcBinDir);

        /* AUDIT-05 + Codex-11 + Codex-12: формируем и записываем apply_update.cmd ДО остановки движка и службы,
         * с откатом при сбое xcopy и синхронным обновлением изолированной копии service_bin. */
        auto escBatch = [](const std::string &s) {
            std::string out;
            out.reserve(s.size());
            for (char c : s) {
                if (c == '%') out += "%%";
                else if (c == '"' || c == '\r' || c == '\n') continue;
                else out.push_back(c);
            }
            return out;
        };
        wchar_t sysDirBuf[MAX_PATH] = {0};
        UINT sysDirLen = GetSystemDirectoryW(sysDirBuf, MAX_PATH);
        std::wstring sysDir = (sysDirLen > 0 && sysDirLen < MAX_PATH) ? std::wstring(sysDirBuf, sysDirLen) : L"C:\\Windows\\System32";
        const std::string s32 = escBatch(wideToUtf8(sysDir));

        const std::string pidStr = std::to_string(GetCurrentProcessId());
        const std::string pPayload = escBatch(wideToUtf8(payloadDir));
        const std::string pExeDir  = escBatch(wideToUtf8(exeDir));
        const std::string pExeFull = escBatch(wideToUtf8(exeFull));
        const std::string pStage   = escBatch(wideToUtf8(stageDir));
        const std::string pZip     = escBatch(wideToUtf8(zipPath));
        const std::string pBackup  = escBatch(wideToUtf8(updDir + L"\\rollback"));
        const std::string pSvcBin  = separateSvcBin ? escBatch(wideToUtf8(svcBinDir)) : std::string();

        std::string svcMirrorBlock;
        if (separateSvcBin) {
            svcMirrorBlock =
                "\"" + s32 + "\\xcopy.exe\" /Y \"" + pPayload + "\\BypassDPI.exe\" \"" + pSvcBin + "\\\" >nul\r\n"
                "if errorlevel 1 goto rollback\r\n"
                "if exist \"" + pPayload + "\\WinDivert.dll\" \"" + s32 + "\\xcopy.exe\" /Y \"" + pPayload + "\\WinDivert.dll\" \"" + pSvcBin + "\\\" >nul\r\n"
                "if exist \"" + pPayload + "\\WinDivert64.sys\" \"" + s32 + "\\xcopy.exe\" /Y \"" + pPayload + "\\WinDivert64.sys\" \"" + pSvcBin + "\\\" >nul\r\n"
                "if exist \"" + pPayload + "\\bypassdpi_fast.dll\" \"" + s32 + "\\xcopy.exe\" /Y \"" + pPayload + "\\bypassdpi_fast.dll\" \"" + pSvcBin + "\\\" >nul\r\n"
                "if exist \"" + pPayload + "\\scripts\\*.lua\" \"" + s32 + "\\xcopy.exe\" /E /Y /I \"" + pPayload + "\\scripts\" \"" + pSvcBin + "\\scripts\\\" >nul\r\n";
        }

        std::wstring batPath = updDir + L"\\apply_update.cmd";
        std::string bat =
            "@echo off\r\n"
            "\"" + s32 + "\\chcp.com\" 65001 >nul\r\n"
            "set /a tries=0\r\n"
            ":wait_exit\r\n"
            "\"" + s32 + "\\tasklist.exe\" /FI \"PID eq " + pidStr + "\" /NH /FO CSV 2>nul | \"" + s32 + "\\findstr.exe\" /C:\",\\\"" + pidStr + "\\\"\" >nul\r\n"
            "if not errorlevel 1 (\r\n"
            "  set /a tries+=1\r\n"
            "  if %tries% LSS 15 (\r\n"
            "    \"" + s32 + "\\timeout.exe\" /t 1 /nobreak >nul\r\n"
            "    goto wait_exit\r\n"
            "  )\r\n"
            ")\r\n"
            "rmdir /s /q \"" + pBackup + "\" >nul 2>&1\r\n"
            "mkdir \"" + pBackup + "\" >nul 2>&1\r\n"
            "if exist \"" + pExeDir + "\\BypassDPI.exe\" \"" + s32 + "\\xcopy.exe\" /Y \"" + pExeDir + "\\BypassDPI.exe\" \"" + pBackup + "\\\" >nul\r\n"
            "if exist \"" + pExeDir + "\\bypassdpi_fast.dll\" \"" + s32 + "\\xcopy.exe\" /Y \"" + pExeDir + "\\bypassdpi_fast.dll\" \"" + pBackup + "\\\" >nul\r\n"
            "if exist \"" + pExeDir + "\\WinDivert.dll\" \"" + s32 + "\\xcopy.exe\" /Y \"" + pExeDir + "\\WinDivert.dll\" \"" + pBackup + "\\\" >nul\r\n"
            "if exist \"" + pExeDir + "\\WinDivert64.sys\" \"" + s32 + "\\xcopy.exe\" /Y \"" + pExeDir + "\\WinDivert64.sys\" \"" + pBackup + "\\\" >nul\r\n"
            "\"" + s32 + "\\xcopy.exe\" /E /Y /I \"" + pPayload + "\\*\" \"" + pExeDir + "\\\" >nul\r\n"
            "if errorlevel 1 goto rollback\r\n" +
            svcMirrorBlock +
            (svcRun ? ("\"" + s32 + "\\sc.exe\" start BypassDPIService >nul 2>&1\r\n") : "") +
            "start \"\" \"" + pExeFull + "\"\r\n"
            "rmdir /s /q \"" + pBackup + "\" >nul 2>&1\r\n"
            "rmdir /s /q \"" + pStage + "\" >nul 2>&1\r\n"
            "del /f /q \"" + pZip + "\" >nul 2>&1\r\n"
            "del /f /q \"%~f0\" >nul 2>&1\r\n"
            "exit /b 0\r\n"
            ":rollback\r\n"
            "if exist \"" + pBackup + "\\*\" \"" + s32 + "\\xcopy.exe\" /E /Y /I \"" + pBackup + "\\*\" \"" + pExeDir + "\\\" >nul 2>&1\r\n" +
            (svcRun ? ("\"" + s32 + "\\sc.exe\" start BypassDPIService >nul 2>&1\r\n") : "") +
            "start \"\" \"" + pExeFull + "\"\r\n"
            "exit /b 1\r\n";

        if (!atomicWriteFileUtf8(batPath, bat)) {
            fail("error", "write_script_failed", "upd_err");
            return;
        }

        const bool wasEngineRunning = (engine_is_running() != 0);
        const bool wasTgRunning = (engine_tg_proxy_is_running() != 0);
        auto restorePreUpdateState = [&]() {
            if (svcRun) {
                std::string rerr;
                BypassService::startService(rerr);
                emitServiceState();
            } else if (wasEngineRunning) {
                startBypass();
            }
            if (wasTgRunning && !svcRun) {
                startTelegramAsync(true, false);
            }
        };

        /* Останавливаем движки и службу только после успешной записи скрипта обновления */
        engine_stop();
        if (wasTgRunning) {
            engine_tg_proxy_stop();
            m_tgRunning.store(false);
        }
        if (svcRun) {
            std::string serr;
            if (!BypassService::stopService(serr)) {
                LOG_E("Auto-update aborted: cannot stop BypassDPIService (%s)", serr.c_str());
                restorePreUpdateState();
                fail("error", "stop_service_failed", "upd_err");
                return;
            }
        }

        std::wstring cmdLine = L"\"" + cmdExe + L"\" /c \"" + batPath + L"\"";
        STARTUPINFOW si{};
        si.cb = sizeof(si);
        PROCESS_INFORMATION pi{};
        if (CreateProcessW(cmdExe.c_str(), cmdLine.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                           nullptr, sysDir.c_str(), &si, &pi)) {
            CloseHandle(pi.hProcess);
            CloseHandle(pi.hThread);
            emitUpdateState("restarting");
            if (m_hwnd) PostMessageW(m_hwnd, WM_APP_QUIT, 0, 0);
        } else {
            LOG_E("Auto-update: failed to launch updater script, restoring previous state");
            restorePreUpdateState();
            fail("error", "launch_updater_failed", "upd_err");
        }
    });
}

/* =========================================================================
 * Smart Auto-Test 4.0: Per-Service Combo Profile Generator (auto_combo.lua)
 * ========================================================================= */

std::vector<std::string> AppBackend::expandServiceDomains(const std::string &host) {
    std::string h = lowerStr(probeTargetHostOnly(host));
    if (h.rfind("www.", 0) == 0 && h.size() > 4) h = h.substr(4);
    if (h.empty()) return {};

    auto endsWith = [](const std::string &s, const std::string &suf) {
        if (s == suf) return true;
        return s.size() > suf.size() && s[s.size() - suf.size() - 1] == '.' &&
               s.compare(s.size() - suf.size(), suf.size(), suf) == 0;
    };

    if (endsWith(h, "youtube.com") || endsWith(h, "ytimg.com") || endsWith(h, "googlevideo.com") || endsWith(h, "youtu.be")) {
        return { "youtube.com", "googlevideo.com", "ytimg.com", "youtu.be", "ggpht.com" };
    }
    if (endsWith(h, "discord.com") || endsWith(h, "discord.gg") || endsWith(h, "discordapp.com")) {
        return { "discord.com", "discord.gg", "discordapp.com", "discord.media", "discordcdn.com" };
    }
    if (endsWith(h, "roblox.com") || endsWith(h, "rbxcdn.com")) {
        return { "roblox.com", "rbxcdn.com" };
    }
    if (endsWith(h, "instagram.com")) {
        return { "instagram.com", "cdninstagram.com" };
    }
    if (endsWith(h, "facebook.com") || endsWith(h, "fb.com")) {
        return { "facebook.com", "fbcdn.net", "fb.com" };
    }
    if (endsWith(h, "x.com") || endsWith(h, "twitter.com")) {
        return { "x.com", "twitter.com", "twimg.com" };
    }
    if (endsWith(h, "spotify.com")) {
        return { "spotify.com", "scdn.co" };
    }
    if (endsWith(h, "twitch.tv")) {
        return { "twitch.tv", "ttvnw.net", "jtvnw.net" };
    }
    if (endsWith(h, "steampowered.com") || endsWith(h, "steamcommunity.com")) {
        return { "steampowered.com", "steamcommunity.com", "steamstatic.com" };
    }
    return { h };
}

static const char *luaMethodName(desync_method_t m) {
    switch (m) {
        case DESYNC_NONE:               return "none";
        case DESYNC_SPLIT:              return "split";
        case DESYNC_DISORDER:           return "disorder";
        case DESYNC_MULTISPLIT:         return "multisplit";
        case DESYNC_MULTIDISORDER:      return "multidisorder";
        case DESYNC_FAKE:               return "fake";
        case DESYNC_FAKE_SPLIT:         return "fake_split";
        case DESYNC_FAKE_DISORDER:      return "fake_disorder";
        case DESYNC_FAKE_MULTISPLIT:    return "fake_multisplit";
        case DESYNC_FAKE_MULTIDISORDER: return "fake_multidisorder";
        case DESYNC_HOSTFAKESPLIT:      return "hostfakesplit";
        case DESYNC_FAKEDSPLIT:         return "fakedsplit";
        case DESYNC_FAKEDDISORDER:      return "fakeddisorder";
        case DESYNC_SYNDATA:            return "syndata";
        default:                        return "hostfakesplit";
    }
}

static std::string luaFoolingCsv(fooling_flags_t f) {
    std::string out;
    auto add = [&](const char *tok) { if (!out.empty()) out += ","; out += tok; };
    if (f & FOOL_BADSEQ)    add("badseq");
    if (f & FOOL_BADSUM)    add("badsum");
    if (f & FOOL_DATANOACK) add("datanoack");
    if (f & FOOL_BADTS)     add("badts");
    if (f & FOOL_MD5SIG)    add("md5sig");
    return out.empty() ? "none" : out;
}

static std::string luaTlsModCsv(uint8_t m) {
    std::string out;
    auto add = [&](const char *tok) { if (!out.empty()) out += ","; out += tok; };
    if (m & TLS_MOD_RND)    add("rnd");
    if (m & TLS_MOD_DUPSID) add("dupsid");
    if (m & TLS_MOD_RNDSNI) add("rndsni");
    return out;
}

std::string AppBackend::generateComboLuaScript(const std::string &baseName, const strategy_t &baseStrat,
                                               const std::vector<ComboRule> &rules) {
    (void)baseStrat;
    std::ostringstream os;
    os << "-- Auto-generated by BypassDPI Smart Auto-Test 4.0 (Combo Profile)\n";
    os << "-- Base fallback strategy: " << baseName << "\n\n";
    os << "local function match_any(sni, list)\n";
    os << "  for i = 1, #list do\n";
    os << "    if dpi.match_domain(sni, list[i]) then return true end\n";
    os << "  end\n";
    os << "  return false\n";
    os << "end\n\n";
    os << "function on_tls_client_hello(ctx)\n";
    os << "  local sni = ctx.sni or \"\"\n";
    os << "  if sni == \"\" then return nil end\n\n";

    std::unordered_set<std::string> emittedDomains;
    for (const auto &r : rules) {
        strategy_t st{};
        if (!CmdlineParser::parse(r.cand_cmdline, &st, nullptr)) continue;
        std::vector<std::string> uniqDoms;
        for (const auto &d : r.domains) {
            if (emittedDomains.insert(d).second) uniqDoms.push_back(d);
        }
        if (uniqDoms.empty()) continue;

        os << "  -- " << r.host << " -> " << r.cand_name << " (" << r.latency_ms << "ms)\n";
        os << "  if match_any(sni, { ";
        for (size_t i = 0; i < uniqDoms.size(); ++i) {
            if (i) os << ", ";
            os << "\"" << uniqDoms[i] << "\"";
        }
        os << " }) then\n";
        os << "    return dpi.run(\"" << luaMethodName(st.method) << "\", {"
           << " ttl=" << static_cast<int>(st.fake_ttl)
           << ", autottl=" << static_cast<int>(st.autottl_delta)
           << ", split_pos=" << static_cast<int>(st.split_pos)
           << ", repeats=" << static_cast<int>(st.repeats)
           << ", frags=" << static_cast<int>(st.fragment_count)
           << ", seqovl=" << static_cast<int>(st.seqovl)
           << ", wssize=" << static_cast<int>(st.wssize)
           << ", wssize_scale=" << static_cast<int>(st.wssize_scale)
           << ", fooling=\"" << luaFoolingCsv(st.fooling) << "\"";
        std::string tmod = luaTlsModCsv(st.tls_mod);
        if (!tmod.empty()) os << ", tls_mod=\"" << tmod << "\"";
        if (st.fake_host[0] != '\0') os << ", fake_host=\"" << st.fake_host << "\"";
        os << " })\n";
        os << "  end\n\n";
    }

    os << "  return nil -- fallback to base strategy\n";
    os << "end\n";
    return os.str();
}

void AppBackend::applyAutoCombo() {
    if (m_autoTestRunning.load()) return;
    int baseRow = -1;
    std::vector<ComboRule> rules;
    {
        std::lock_guard<std::mutex> lk(m_comboMutex);
        baseRow = m_lastComboBaseRow;
        rules = m_lastComboRules;
    }
    const auto &cands = CmdlineParser::autoTestCandidates();
    if (baseRow < 0 || baseRow >= static_cast<int>(cands.size()) || rules.empty()) {
        emitJson(json({ {"type", "toast"}, {"level", "err"}, {"msg", "combo_empty"} }).dump());
        return;
    }

    strategy_t baseStrat{};
    if (!CmdlineParser::parse(cands[static_cast<size_t>(baseRow)].cmdline, &baseStrat, nullptr)) {
        emitJson(json({ {"type", "toast"}, {"level", "err"}, {"msg", "combo_empty"} }).dump());
        return;
    }

    std::string luaCode = generateComboLuaScript(cands[static_cast<size_t>(baseRow)].name, baseStrat, rules);
    std::wstring scriptPath = scriptsDirW() + L"\\auto_combo.lua";
    if (!atomicWriteFileUtf8(scriptPath, luaCode)) {
        emitJson(json({ {"type", "toast"}, {"level", "err"}, {"msg", "combo_save_err"} }).dump());
        return;
    }

    char errBuf[256] = {0};
    int luaOk = engine_lua_load_file(wideToUtf8(scriptPath).c_str(), errBuf, sizeof(errBuf));
    if (!luaOk) {
        LOG_E("Combo Lua script load failed: %s", errBuf);
        emitJson(json({ {"type", "toast"}, {"level", "err"}, {"msg", std::string(errBuf)} }).dump());
        return;
    }

    {
        std::lock_guard<std::mutex> lk(m_cfgMutex);
        baseStrat.all_domains = m_cfg.all_domains ? 1 : 0;
        m_cfg.active_preset = static_cast<int>(CmdlineParser::presets().size());
        m_cfg.custom_cmdline = CmdlineParser::format(baseStrat);
        m_strategy = baseStrat;
        syncConfigFieldsFromStrategyLocked(baseStrat);
        m_cfg.active_lua_script = "auto_combo.lua";
        saveConfigLocked();
    }

    pushFullState();
    if (engine_is_running()) {
        enqueueEngineRestart(true);
    } else {
        startBypass();
    }
    LOG_S("Auto-Test 4.0 Combo Profile applied (%zu per-service rules -> scripts/auto_combo.lua)", rules.size());
    emitJson(json({ {"type", "toast"}, {"level", "ok"}, {"msg", "combo_applied"} }).dump());
}

/* =========================================================================
 * Windows Service Management (BypassDPIService)
 * ========================================================================= */

void AppBackend::emitServiceState(const std::string &errorMsg, const std::string &toastKey) {
    bool installed = false, running = false;
    BypassService::queryStatus(installed, running);
    emitJson(json({
        {"type", "service_state"},
        {"installed", installed},
        {"running", running},
        {"busy", m_svcBusy.load()},
        {"error", errorMsg}
    }).dump());
    if (!toastKey.empty()) {
        emitJson(json({ {"type", "toast"}, {"level", errorMsg.empty() ? "ok" : "err"}, {"msg", toastKey} }).dump());
    }
}

void AppBackend::serviceActionAsync(const std::string &action) {
    if (m_svcBusy.exchange(true)) return;
    emitServiceState();

    spawnBg([this, action]() {
        std::lock_guard<std::mutex> lk(m_svcMutex);
        std::string err;
        bool ok = false;
        std::string toastKey;

        if (action == "install") {
            /* Останавливаем локальный движок и Telegram proxy перед запуском службы */
            engine_stop();
            if (engine_tg_proxy_is_running()) {
                engine_tg_proxy_stop();
                m_tgRunning.store(false);
            }
            bool savedCfg = false;
            {
                std::lock_guard<std::mutex> clk(m_cfgMutex);
                savedCfg = saveConfigLocked();
            }
            if (!savedCfg) {
                err = "Failed to save config.json before installing service";
                ok = false;
            } else {
                ok = BypassService::installAndStart(appDataDirW(), err);
            }
            toastKey = ok ? "svc_installed" : "svc_err";
        } else if (action == "start") {
            engine_stop();
            if (engine_tg_proxy_is_running()) {
                engine_tg_proxy_stop();
                m_tgRunning.store(false);
            }
            if (!BypassService::syncConfigFromUserDir(appDataDirW())) {
                err = "Failed to sync configuration and lists into service directory";
                ok = false;
            } else {
                ok = BypassService::startService(err);
            }
            toastKey = ok ? "svc_started" : "svc_err";
        } else if (action == "stop") {
            ok = BypassService::stopService(err);
            toastKey = ok ? "svc_stopped" : "svc_err";
        } else if (action == "uninstall") {
            ok = BypassService::uninstallService(err);
            toastKey = ok ? "svc_removed" : "svc_err";
        }

        if (!ok && !err.empty()) {
            LOG_E("Windows Service (%s) failed: %s", action.c_str(), err.c_str());
        } else if (ok) {
            LOG_S("Windows Service action '%s' completed", action.c_str());
        }
        m_svcBusy.store(false);
        emitServiceState(ok ? "" : err, toastKey);
    });
}

void AppBackend::startOnlineListDownload(const std::string &sourceName, const std::string &url, bool isIpList) {
    if (m_downloadingList.exchange(true)) return;
    if (m_autoTestRunning.load()) { m_downloadingList.store(false); return; }

    emitJson(json({ {"type", "list_progress"}, {"busy", true}, {"source", sourceName} }).dump());
    spawnBg([this, sourceName, url, isIpList]() {
        if (!m_shuttingDown.load()) engine_reset_http_cancel();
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
            std::unordered_set<std::string> seen;
            std::vector<std::string> ordered;
            const size_t estLines = std::min<size_t>(downloaded.size() / 16 + 1024, 300000);
            seen.reserve(estLines);
            ordered.reserve(estLines);
            {
                std::istringstream iss(readFileUtf8(dest));
                std::string l;
                while (std::getline(iss, l)) {
                    l = trimStr(l);
                    if (!l.empty() && seen.insert(l).second) ordered.push_back(std::move(l));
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
                    if (!dom.empty() && seen.insert(dom).second) ordered.push_back(std::move(dom));
                }
            }
            added = static_cast<int>(ordered.size()) - before;
            total = static_cast<int>(ordered.size());

            if (total == 0) {
                errMsg = "No valid entries found in downloaded list.";
            } else {
                size_t totalBytes = ordered.size();
                for (const auto &item : ordered) totalBytes += item.size();
                std::string joined;
                joined.reserve(totalBytes);
                for (size_t i = 0; i < ordered.size(); ++i) {
                    if (i) joined.push_back('\n');
                    joined.append(ordered[i]);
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
        refreshExtraListCounts();
        int extDom = m_extDomainCount.load();
        int extIp  = m_extIpCount.load();
        rememberEvent(m_lastListDoneEvent, json({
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
    if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);

    std::lock_guard<std::mutex> tlk(m_autoTestThreadMutex);
    if (m_autoTestThread.joinable()) m_autoTestThread.join();

    m_autoTestThread = std::thread([this, hosts = std::move(hosts), quickSetup, fastStop]() {
        const ULONGLONG testStartTick = GetTickCount64();

        /* Временно приостанавливаем пользовательский Lua-хук, чтобы не искажал замеры стратегий */
        struct LuaSuspendGuard {
            LuaSuspendGuard() { engine_lua_set_suspended(1); }
            ~LuaSuspendGuard() { engine_lua_set_suspended(0); }
        } luaGuard;

        /* Барьер (BDPI-052): дожидаемся завершения всех задач в m_engineQueue, затем останавливаем движок */
        drainEngineQueue();
        if (engine_is_running()) {
            engine_stop();
            Sleep(60);
        }
        if (m_autoTestCancel.load() || m_shuttingDown.load()) {
            m_autoTestRunning.store(false);
            emitJson(json({ {"type", "autotest_done"}, {"cancelled", true}, {"quick", quickSetup}, {"best_row", -1} }).dump());
            if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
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
            if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
            return;
        }
        if (canaryOk.load() == 0) {
            m_autoTestRunning.store(false);
            emitJson(json({
                {"type", "autotest_aborted"},
                {"reason", "No internet connection (ya.ru, vk.com, example.com all failed) — check network/DNS/antivirus."}
            }).dump());
            if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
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
            if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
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

        /* Smart Auto-Test 4.0: отслеживаем победителя отдельно по каждому заблокированному сайту */
        std::vector<int> hostBestRow(hosts.size(), -1);
        std::vector<int> hostBestMs(hosts.size(), 999999);
        std::vector<std::vector<int>> matrixMs(cands.size(), std::vector<int>(hosts.size(), -1));

        for (size_t p = 0; p < cands.size(); ++p) {
            if (m_autoTestCancel.load() || m_shuttingDown.load()) { cancelled = true; break; }
            emitJson(json({
                {"type", "autotest_row_start"},
                {"row", static_cast<int>(p)},
                {"name", cands[p].name},
                {"elapsed_sec", static_cast<int>((GetTickCount64() - testStartTick) / 1000ULL)}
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
                if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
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
                    if (results[i].ok) {
                        passed++;
                        totalMs += results[i].latency_ms;
                        matrixMs[p][i] = results[i].latency_ms;
                        if (hostBestRow[i] < 0 || results[i].latency_ms < hostBestMs[i]) {
                            hostBestRow[i] = static_cast<int>(p);
                            hostBestMs[i] = results[i].latency_ms;
                        }
                    }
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
                {"elapsed_sec", static_cast<int>((GetTickCount64() - testStartTick) / 1000ULL)},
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
                    syncConfigFieldsFromStrategyLocked(parsed);
                    saveConfigLocked();
                    m_pendingStartProfile = cands[static_cast<size_t>(bestRow)].name;
                }
                pushFullState();
                startBypass();
            }
        }

        /* Smart Auto-Test 4.0: собираем комбо-профиль (если комбинация стратегий пробивает БОЛЬШЕ сайтов, чем одна) */
        int comboUnblocked = 0;
        std::vector<ComboRule> comboRules;
        json comboPlanJson = json::array();
        if (!cancelled && bestRow >= 0 && !blockedIdx.empty()) {
            for (size_t idx : blockedIdx) {
                /* Если сам глобальный победитель bestRow пробивает этот сайт — отдельное правило не нужно */
                if (matrixMs[static_cast<size_t>(bestRow)][idx] >= 0) {
                    comboUnblocked++;
                    continue;
                }
                int hr = hostBestRow[idx];
                if (hr >= 0 && hr < static_cast<int>(cands.size())) {
                    comboUnblocked++;
                    ComboRule cr{};
                    cr.host = hosts[idx];
                    cr.domains = expandServiceDomains(hosts[idx]);
                    cr.cand_row = hr;
                    cr.cand_name = cands[static_cast<size_t>(hr)].name;
                    cr.cand_cmdline = cands[static_cast<size_t>(hr)].cmdline;
                    cr.latency_ms = hostBestMs[idx];
                    comboPlanJson.push_back({
                        {"host", probeTargetHostOnly(cr.host)},
                        {"row", cr.cand_row},
                        {"name", cr.cand_name},
                        {"ms", cr.latency_ms}
                    });
                    comboRules.push_back(std::move(cr));
                }
            }
        }
        bool comboAvailable = (comboUnblocked > bestUnblocked && !comboRules.empty());
        {
            std::lock_guard<std::mutex> lk(m_comboMutex);
            m_lastComboBaseRow = comboAvailable ? bestRow : -1;
            m_lastComboRules = comboAvailable ? comboRules : std::vector<ComboRule>{};
        }

        rememberEvent(m_lastAutoTestEvent, json({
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
            {"combo_available", comboAvailable},
            {"combo_unblocked", comboUnblocked},
            {"combo_plan", comboPlanJson},
            {"dns_warning", baseDnsErrs >= 2},
            {"stall16k_detected", baseStall16k >= 1},
            {"all_open_baseline", blockedIdx.empty()},
            {"elapsed_sec", static_cast<int>((GetTickCount64() - testStartTick) / 1000ULL)}
        }).dump());
        if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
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
                PostMessageW(m_hwnd, WM_START_DRAG, 0, 0);
            }
        } else if (cmd == "win_min") {
            if (m_hwnd) ShowWindow(m_hwnd, SW_MINIMIZE);
        } else if (cmd == "win_max") {
            if (m_hwnd) ShowWindow(m_hwnd, IsZoomed(m_hwnd) ? SW_RESTORE : SW_MAXIMIZE);
        } else if (cmd == "win_tray") {
            if (m_hwnd) PostMessageW(m_hwnd, WM_HIDE_TO_TRAY, 0, 0);
        } else if (cmd == "win_close") {
            if (m_hwnd) PostMessageW(m_hwnd, WM_CLOSE, 0, 0);
        } else if (cmd == "set_lang") {
            std::string l = j.value("lang", "ru");
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.lang = (l == "en") ? "en" : "ru";
                saveConfigLocked();
            }
            if (m_hwnd) PostMessageW(m_hwnd, WM_TRAY_UPDATE, 0, 0);
        } else if (cmd == "set_theme") {
            std::string th = j.value("theme", "obsidian");
            if (th == "obsidian" || th == "light" || th == "purple" ||
                th == "anime" || th == "cyber" || th == "ocean") {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.theme = th;
                saveConfigLocked();
            }
            if (m_hwnd) PostMessageW(m_hwnd, WM_THEME_UPDATE, 0, 0);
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
                    syncConfigFieldsFromStrategyLocked(m_strategy);
                    saveConfigLocked();
                    newCmd = CmdlineParser::format(m_strategy);
                    needRestart = engine_is_running() && (std::memcmp(&prev, &m_strategy, sizeof(strategy_t)) != 0);
                }
            }
            pushFullState();
            if (needRestart) {
                enqueueEngineRestart(false);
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
                syncConfigFieldsFromStrategyLocked(parsed);
                saveConfigLocked();
            }
            pushFullState();
            if (wasRunning || autoStart) {
                enqueueEngineRestart(true);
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
                enqueueEngineRestart(false);
            }
        } else if (cmd == "save_settings") {
            if (m_autoTestRunning.load()) return;
            bool needRestart = false;
            bool listsChanged = false;
            {
                std::unique_lock<std::mutex> lk(m_cfgMutex);
                /* AUDIT-21: транзакционная валидация типов на временной копии nextCfg до коммита */
                AppConfig nextCfg = m_cfg;
                auto getInt = [&](const char *k, int def, int lo, int hi) -> int {
                    if (j.contains(k) && j[k].is_number_integer()) return std::clamp(j[k].get<int>(), lo, hi);
                    return def;
                };
                auto getBool = [&](const char *k, bool def) -> bool {
                    if (j.contains(k) && j[k].is_boolean()) return j[k].get<bool>();
                    return def;
                };
                nextCfg.fake_ttl = getInt("fake_ttl", nextCfg.fake_ttl, 1, 255);
                nextCfg.auto_ttl_delta = getInt("auto_ttl_delta", nextCfg.auto_ttl_delta, 0, 30);
                nextCfg.split_pos = getInt("split_pos", nextCfg.split_pos, 0, 4096);
                nextCfg.repeats = getInt("repeats", nextCfg.repeats, 1, 20);
                nextCfg.fragment_count = getInt("fragment_count", nextCfg.fragment_count, 2, 64);
                nextCfg.seqovl = getInt("seqovl", nextCfg.seqovl, 0, 652);
                nextCfg.wssize = getInt("wssize", nextCfg.wssize, 0, 65535);
                nextCfg.udplen_inc = getInt("udplen_inc", nextCfg.udplen_inc, 0, 64);
                nextCfg.fooling_mode = getInt("fooling_mode", nextCfg.fooling_mode, 0, 11);
                nextCfg.quic_mode = getInt("quic_mode", nextCfg.quic_mode, 0, 3);
                nextCfg.all_domains = getBool("all_domains", nextCfg.all_domains);
                nextCfg.syndata_on_syn = getBool("syndata_on_syn", nextCfg.syndata_on_syn);
                nextCfg.smart_tls_fake = getBool("smart_tls_fake", nextCfg.smart_tls_fake);
                nextCfg.auto_circular = getBool("auto_circular", nextCfg.auto_circular);
                nextCfg.wgobfs = getBool("wgobfs", nextCfg.wgobfs);
                if (j.contains("fake_host") && j["fake_host"].is_string()) {
                    std::string fh = trimStr(j["fake_host"].get<std::string>());
                    if (fh.empty() || CmdlineParser::isValidFakeHost(fh)) nextCfg.fake_host = fh;
                }
                if (j.contains("hostlist") && j["hostlist"].is_string()) nextCfg.hostlist = j["hostlist"].get<std::string>();
                if (j.contains("ip_ranges") && j["ip_ranges"].is_string()) nextCfg.ip_ranges = j["ip_ranges"].get<std::string>();

                AppConfig prevCfg = m_cfg;
                strategy_t prev = m_strategy;
                std::string prevHosts = m_cfg.hostlist;
                std::string prevIps   = m_cfg.ip_ranges;
                m_cfg = std::move(nextCfg);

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
                if (m_cfg.wssize == 0) {
                    m_cfg.wssize_scale = 0;
                } else if (m_cfg.wssize <= 16 && m_cfg.wssize_scale == 0) {
                    m_cfg.wssize_scale = 6;
                }
                m_strategy.wssize_scale = static_cast<uint8_t>(std::clamp(m_cfg.wssize_scale, 0, 14));
                m_strategy.udplen_inc = static_cast<uint8_t>(m_cfg.udplen_inc);
                m_strategy.fooling = CmdlineParser::flagsFromFoolingMode(m_cfg.fooling_mode, m_strategy.fooling);
                m_strategy.quic_mode = (m_cfg.quic_mode == 1) ? QUIC_BLOCK
                                     : (m_cfg.quic_mode == 2) ? QUIC_PASS
                                     : (m_cfg.quic_mode == 3) ? QUIC_FAKE
                                     : QUIC_FRAGMENT;
                m_strategy.all_domains = m_cfg.all_domains ? 1 : 0;
                m_strategy.syndata_on_syn = (m_cfg.syndata_on_syn || m_strategy.method == DESYNC_SYNDATA) ? 1 : 0;
                m_strategy.wgobfs = m_cfg.wgobfs ? 1 : 0;
                m_strategy.auto_circular = m_cfg.auto_circular ? 1 : 0;
                m_strategy.tls_mod = m_cfg.smart_tls_fake
                    ? (m_strategy.tls_mod ? m_strategy.tls_mod : static_cast<uint8_t>(TLS_MOD_RND | TLS_MOD_DUPSID | TLS_MOD_RNDSNI))
                    : 0;
                std::snprintf(m_strategy.fake_host, sizeof(m_strategy.fake_host), "%s", m_cfg.fake_host.c_str());

                bool stratChanged = (std::memcmp(&prev, &m_strategy, sizeof(strategy_t)) != 0);
                if (stratChanged) {
                    /* BDPI-008: сохраняем кастомные параметры стратегии так, чтобы они не сбросились после рестарта */
                    m_cfg.active_preset = static_cast<int>(CmdlineParser::presets().size());
                    m_cfg.custom_cmdline = CmdlineParser::format(m_strategy);
                }
                listsChanged = (m_cfg.hostlist != prevHosts || m_cfg.ip_ranges != prevIps);
                if (!saveConfigLocked()) {
                    /* Codex-01: при ошибке записи config.json откатываем m_cfg и m_strategy и не обещаем сохранение */
                    m_cfg = std::move(prevCfg);
                    m_strategy = prev;
                    listsChanged = false;
                    needRestart = false;
                    lk.unlock();
                    pushFullState();
                    emitJson(json({ {"type", "toast"}, {"level", "err"}, {"msg", "save_err"} }).dump());
                    return;
                }
                needRestart = engine_is_running() && stratChanged;
            }
            pushFullState();
            emitJson(json({ {"type", "toast"}, {"level", "ok"}, {"msg", "saved"} }).dump());
            if (needRestart) {
                enqueueEngineRestart(listsChanged);
            } else if (listsChanged) {
                applyListsToCoreAsync();
            }
        } else if (cmd == "reset_settings") {
            if (m_autoTestRunning.load()) return;
            bool wasRunning = engine_is_running() != 0;
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                std::string keepLang = m_cfg.lang;
                std::string keepTheme = m_cfg.theme;
                bool keepPro = m_cfg.pro_mode;
                bool keepCloseToTray = m_cfg.close_to_tray;
                bool keepAutoStart = m_cfg.windows_autostart;
                std::string keepPass = m_cfg.tg_lan_pass;
                std::string keepDohActive = m_cfg.doh_active_id;
                std::string keepDohLast = m_cfg.doh_last_id;
                std::string keepDohMode = m_cfg.doh_mode;
                auto keepDohBackup = m_cfg.doh_backup;
                auto keepDohAppliedIps = m_cfg.doh_applied_ips;
                m_cfg = AppConfig{};
                m_cfg.lang = keepLang;
                m_cfg.theme = keepTheme;
                m_cfg.pro_mode = keepPro;
                m_cfg.close_to_tray = keepCloseToTray;
                m_cfg.windows_autostart = keepAutoStart;
                m_cfg.tg_lan_pass = keepPass;
                m_cfg.doh_active_id = keepDohActive;
                m_cfg.doh_last_id = keepDohLast;
                m_cfg.doh_mode = keepDohMode;
                m_cfg.doh_backup = std::move(keepDohBackup);
                m_cfg.doh_applied_ips = std::move(keepDohAppliedIps);
                m_cfg.hostlist = engine_get_default_hostlist();
                m_cfg.ip_ranges = engine_get_default_ip_ranges();
                syncStrategyFromConfigLocked();
                engine_lua_unload();
                engine_circular_reset();
                saveConfigLocked();
            }
            pushFullState(true);
            if (wasRunning) {
                enqueueEngineRestart(true);
            } else {
                applyListsToCoreAsync();
            }
        } else if (cmd == "lua_read") {
            std::string path = j.value("path", "");
            std::string code;
            bool readOk = true;
            std::string errMsg;
            if (path.empty()) {
                bool wasActive = (engine_lua_is_active() != 0);
                engine_lua_unload();
                {
                    std::lock_guard<std::mutex> lk(m_cfgMutex);
                    m_cfg.active_lua_script.clear();
                    saveConfigLocked();
                }
                if (wasActive && engine_is_running()) {
                    enqueueEngineRestart(false);
                }
            } else {
                /* BDPI-007 + Codex-06: читаем .lua файлы строго внутри scriptsDirW(), явно различая пустой файл (ok=true) и ошибку чтения (ok=false) */
                std::wstring safePath = resolveScriptPathW(path);
                if (safePath.empty()) {
                    readOk = false;
                    errMsg = "Invalid script path";
                } else if (!readFileUtf8Status(safePath, code)) {
                    readOk = false;
                    errMsg = "Failed to read script file";
                }
            }
            emitJson(json({
                {"type", "lua_loaded"},
                {"path", path},
                {"code", code},
                {"ok", readOk},
                {"error", errMsg},
                {"active", engine_lua_is_active() != 0}
            }).dump());
        } else if (cmd == "lua_apply") {
            if (m_autoTestRunning.load()) return;
            std::string code = j.value("code", "");
            std::string name = j.value("name", "inline.lua");
            if (trimStr(code).empty()) {
                bool wasActive = (engine_lua_is_active() != 0);
                engine_lua_unload();
                {
                    std::lock_guard<std::mutex> lk(m_cfgMutex);
                    m_cfg.active_lua_script.clear();
                    saveConfigLocked();
                }
                if (wasActive && engine_is_running()) {
                    enqueueEngineRestart(false);
                }
                emitJson(json({ {"type", "lua_status"}, {"ok", true}, {"active", false}, {"msg", "unloaded"} }).dump());
                return;
            }
            int prevTls = engine_lua_has_tls_hook();
            int prevUdp = engine_lua_has_udp_hook();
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
            /* BDPI-009: перезапускаем WinDivert, если изменились требования фильтра (autottl/udp_hook) */
            if (engine_is_running() && (engine_lua_has_tls_hook() != prevTls || engine_lua_has_udp_hook() != prevUdp)) {
                enqueueEngineRestart(false);
            }
            emitJson(json({ {"type", "lua_status"}, {"ok", true}, {"active", true}, {"msg", name} }).dump());
        } else if (cmd == "lua_save") {
            if (m_autoTestRunning.load()) return;
            std::string code = j.value("code", "");
            bool isDraft = j.value("draft", false);
            std::string name = sanitizeScriptFilename(j.value("name", "custom_bypass.lua"));
            if (isDraft && !name.empty()) {
                /* Сохраняем черновик в отдельный *.draft.lua, не перезаписывая рабочий файл и не активируя его */
                std::string stem = (name.size() > 4) ? name.substr(0, name.size() - 4) : name;
                if (stem.size() < 6 || stem.compare(stem.size() - 6, 6, ".draft") != 0) {
                    name = sanitizeScriptFilename(stem + ".draft.lua");
                }
                std::wstring fullDraft = name.empty() ? std::wstring() : resolveScriptPathW(name);
                if (fullDraft.empty() || !atomicWriteFileUtf8(fullDraft, code)) {
                    emitJson(json({ {"type", "lua_status"}, {"ok", false}, {"draft", true}, {"active", engine_lua_is_active() != 0}, {"msg", "Write failed"} }).dump());
                    return;
                }
                pushFullState();
                emitJson(json({ {"type", "lua_status"}, {"ok", true}, {"draft", true}, {"active", engine_lua_is_active() != 0}, {"msg", name} }).dump());
                return;
            }
            std::wstring full = name.empty() ? std::wstring() : resolveScriptPathW(name);
            if (full.empty()) {
                emitJson(json({ {"type", "lua_status"}, {"ok", false}, {"active", engine_lua_is_active() != 0}, {"msg", "Invalid script filename"} }).dump());
                return;
            }
            /* Codex-05: сначала компилируем и проверяем скрипт в изолированной песочнице ДО записи на диск,
             * чтобы невалидный Lua не перезаписывал рабочий файл и не ломал автозагрузку при рестарте. */
            strategy_t baseStrat{};
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                baseStrat = m_strategy;
            }
            strategy_t dummyOut{};
            int dummyAct = 0;
            char errBuf[512] = {0};
            if (!engine_lua_dry_run_tls(code.c_str(), "example.com", &baseStrat, &dummyOut, &dummyAct, errBuf, sizeof(errBuf))) {
                emitJson(json({ {"type", "lua_status"}, {"ok", false}, {"active", engine_lua_is_active() != 0}, {"msg", std::string(errBuf)} }).dump());
                return;
            }
            if (!atomicWriteFileUtf8(full, code)) {
                emitJson(json({ {"type", "lua_status"}, {"ok", false}, {"active", engine_lua_is_active() != 0}, {"msg", "Write failed"} }).dump());
                return;
            }
            int prevTls = engine_lua_has_tls_hook();
            int prevUdp = engine_lua_has_udp_hook();
            errBuf[0] = '\0';
            int ok = engine_lua_load_string(code.c_str(), name.c_str(), errBuf, sizeof(errBuf));
            if (ok && engine_lua_is_active()) {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                m_cfg.active_lua_script = name;
                saveConfigLocked();
                if (engine_is_running() && (engine_lua_has_tls_hook() != prevTls || engine_lua_has_udp_hook() != prevUdp)) {
                    enqueueEngineRestart(false);
                }
            }
            pushFullState();
            emitJson(json({ {"type", "lua_status"}, {"ok", ok != 0}, {"active", engine_lua_is_active() != 0}, {"msg", ok ? name : std::string(errBuf)} }).dump());
        } else if (cmd == "lua_open_folder") {
            openUnelevated(m_hwnd, scriptsDirW());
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
                std::unordered_set<std::string> domSet, ipSet;
                std::vector<std::string> domOut, ipOut;
                const size_t est = std::min<size_t>(raw.size() / 16 + 1024, 300000);
                domSet.reserve(est);
                domOut.reserve(est);
                auto loadExisting = [](const std::wstring &p, std::unordered_set<std::string> &st, std::vector<std::string> &v) {
                    std::istringstream iss(readFileUtf8(p));
                    std::string l;
                    while (std::getline(iss, l)) { l = trimStr(l); if (!l.empty() && st.insert(l).second) v.push_back(std::move(l)); }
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
                                else { std::string d = cleanDomain(tok); if (!d.empty() && domSet.insert(d).second) domOut.push_back(std::move(d)); }
                                tok.clear();
                            }
                        } else tok.push_back(c);
                    }
                }
                auto joinVec = [](const std::vector<std::string> &v) {
                    size_t bytes = v.size();
                    for (const auto &s : v) bytes += s.size();
                    std::string r;
                    r.reserve(bytes);
                    for (size_t i = 0; i < v.size(); ++i) { if (i) r.push_back('\n'); r.append(v[i]); }
                    return r;
                };
                bool writeOk = true;
                if (static_cast<int>(domOut.size()) > dBefore && !atomicWriteFileUtf8(domPath, joinVec(domOut))) {
                    writeOk = false;
                }
                if (static_cast<int>(ipOut.size()) > iBefore && !atomicWriteFileUtf8(ipPath, joinVec(ipOut))) {
                    writeOk = false;
                }
                refreshExtraListCounts();
                int actualDom = m_extDomainCount.load();
                int actualIp  = m_extIpCount.load();
                applyListsToCoreAsync();
                rememberEvent(m_lastListDoneEvent, json({
                    {"type", "list_done"},
                    {"source", "File import"},
                    {"is_ip", false},
                    {"added", writeOk ? ((actualDom - dBefore) + (actualIp - iBefore)) : 0},
                    {"total", actualDom + actualIp},
                    {"ext_domains", actualDom},
                    {"ext_ips", actualIp},
                    {"error", writeOk ? "" : "Write failed"}
                }).dump());
                if (!writeOk) {
                    emitJson(json({ {"type", "toast"}, {"level", "err"}, {"msg", "save_err"} }).dump());
                }
            }
        } else if (cmd == "clear_lists") {
            if (m_downloadingList.load() || m_autoTestRunning.load()) return;
            std::wstring dp = listsDirW() + L"\\extra_domains.txt";
            std::wstring ip = listsDirW() + L"\\extra_ipranges.txt";
            auto removeListFile = [](const std::wstring &p) -> bool {
                if (isReparsePointPath(p)) return false;
                if (DeleteFileW(p.c_str())) return true;
                DWORD err = GetLastError();
                return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND);
            };
            bool okDom = removeListFile(dp);
            bool okIp  = removeListFile(ip);
            refreshExtraListCounts();
            applyListsToCoreAsync();
            pushFullState();
            if (!okDom || !okIp) {
                LOG_E("Failed to delete one or more external list files");
                emitJson(json({ {"type", "toast"}, {"level", "err"}, {"msg", "list_clear_err"} }).dump());
            }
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
            if (!openTelegramUri(m_hwnd, utf8ToWide(uri))) {
                /* Telegram Desktop не найден — копируем ссылку в буфер и подсказываем пользователю без системной ошибки */
                std::wstring w = utf8ToWide(uri);
                if (OpenClipboard(m_hwnd)) {
                    EmptyClipboard();
                    SIZE_T bytes = (w.size() + 1) * sizeof(wchar_t);
                    HGLOBAL hMem = GlobalAlloc(GMEM_MOVEABLE, bytes);
                    if (hMem) {
                        void *dst = GlobalLock(hMem);
                        if (dst) {
                            std::memcpy(dst, w.c_str(), bytes);
                            GlobalUnlock(hMem);
                            if (!SetClipboardData(CF_UNICODETEXT, hMem)) GlobalFree(hMem);
                        } else {
                            GlobalFree(hMem);
                        }
                    }
                    CloseClipboard();
                }
                LOG_W("Telegram client not found for tg:// link; copied proxy URI to clipboard");
                emitJson(json({ {"type", "toast"}, {"level", "err"}, {"msg", "tg_not_found"} }).dump());
            }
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
                restartTelegramAsync(true);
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
                restartTelegramAsync(true);
            }
            pushFullState();
        } else if (cmd == "tg_test_dcs") {
            runTelegramDcProbeAsync(j.value("worker", ""));
        } else if (cmd == "autotest_start") {
            std::string raw = migrateLegacyAutoTestHosts(j.value("hosts", ""));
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
        } else if (cmd == "autotest_apply_combo") {
            applyAutoCombo();
        } else if (cmd == "update_check") {
            checkUpdateAsync(false);
        } else if (cmd == "update_download") {
            downloadAndApplyUpdateAsync();
        } else if (cmd == "service_install") {
            serviceActionAsync("install");
        } else if (cmd == "service_start") {
            serviceActionAsync("start");
        } else if (cmd == "service_stop") {
            serviceActionAsync("stop");
        } else if (cmd == "service_uninstall") {
            serviceActionAsync("uninstall");
        } else if (cmd == "diag_run") {
            runDiagnosticsAsync();
            emitDohState();
        } else if (cmd == "doh_apply") {
            std::string pid = j.value("provider", "cloudflare");
            applySystemDohAsync(pid);
        } else if (cmd == "doh_restore") {
            restoreSystemDohAsync();
        } else if (cmd == "doh_reset_dhcp") {
            resetDnsToDhcpAsync();
        } else if (cmd == "doh_toggle_quick") {
            std::string activeId, lastId;
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                activeId = m_cfg.doh_active_id;
                lastId = m_cfg.doh_last_id.empty() ? "cloudflare" : m_cfg.doh_last_id;
            }
            if (!activeId.empty()) {
                restoreSystemDohAsync();
            } else {
                applySystemDohAsync(lastId);
            }
        } else if (cmd == "open_url") {
            std::string u = j.value("url", "");
            if (isAllowedExternalUrl(u)) {
                openUnelevated(m_hwnd, utf8ToWide(u));
            } else {
                LOG_W("Blocked external URL outside allowlist");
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
                    if (ipr.empty()) ipr = pj.value("ipRanges", "");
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
                    /* BDPI-061: синхронизируем все 16 полей m_cfg, чтобы save_settings не затёр профиль */
                    syncConfigFieldsFromStrategyLocked(parsed);
                    if (!hl.empty()) m_cfg.hostlist = hl;
                    if (!ipr.empty()) m_cfg.ip_ranges = ipr;
                    saveConfigLocked();
                }
                pushFullState();
                if (engine_is_running()) {
                    enqueueEngineRestart(true);
                } else {
                    applyListsToCoreAsync();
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
                            {"name", "BypassDPI 3.2 Profile"},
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

/* =========================================================================
 * Local Authenticated Named Pipe Control Server (bypassdpi-mcp / automation)
 * ========================================================================= */

namespace {
bool constantTimeEquals(const std::string &a, const std::string &b) {
    if (a.size() != b.size() || a.empty()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) {
        diff |= static_cast<unsigned char>(a[i]) ^ static_cast<unsigned char>(b[i]);
    }
    return diff == 0;
}

std::string generateControlTokenHex() {
    unsigned char raw[32] = {0};
    if (BCryptGenRandom(nullptr, raw, static_cast<ULONG>(sizeof(raw)), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        std::random_device rd;
        for (size_t i = 0; i < sizeof(raw); ++i) raw[i] = static_cast<unsigned char>(rd() & 0xFFu);
    }
    static const char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(sizeof(raw) * 2);
    for (unsigned char b : raw) {
        out.push_back(kHex[(b >> 4) & 0x0Fu]);
        out.push_back(kHex[b & 0x0Fu]);
    }
    return out;
}

std::wstring buildOwnerPipeSddlW() {
#ifdef BYPASSDPI_TEST_BUILD
    std::wstring sddl = L"D:P(A;;GA;;;BA)(A;;GA;;;SY)";
    HANDLE tok = nullptr;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tok)) {
        DWORD needed = 0;
        GetTokenInformation(tok, TokenUser, nullptr, 0, &needed);
        if (needed > 0 && needed < 4096) {
            std::vector<unsigned char> buf(needed);
            if (GetTokenInformation(tok, TokenUser, buf.data(), needed, &needed)) {
                auto *tu = reinterpret_cast<const TOKEN_USER *>(buf.data());
                LPWSTR sidStr = nullptr;
                if (tu->User.Sid && ConvertSidToStringSidW(tu->User.Sid, &sidStr) && sidStr) {
                    sddl += L"(A;;GRGW;;;";
                    sddl += sidStr;
                    sddl += L")";
                    LocalFree(sidStr);
                }
            }
        }
        CloseHandle(tok);
    }
    return sddl;
#else
    /* AUDIT-06: в продакшне Named Pipe открыт ТОЛЬКО для High-integrity / Admin / SYSTEM процессов */
    return L"D:P(A;;GA;;;BA)(A;;GA;;;SY)S:(ML;;NW;;;HI)";
#endif
}

bool overlappedReadLine(HANDLE pipe, HANDLE stopEvent, std::string &outLine, DWORD timeoutMs) {
    outLine.clear();
    HANDLE ioEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ioEv) return false;
    char buf[4096];
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    bool ok = false;
    while (outLine.size() < 65536) {
        OVERLAPPED ov{};
        ov.hEvent = ioEv;
        ResetEvent(ioEv);
        DWORD got = 0;
        BOOL immediate = ReadFile(pipe, buf, sizeof(buf), &got, &ov);
        if (!immediate) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                ULONGLONG now = GetTickCount64();
                DWORD rem = (now < deadline) ? static_cast<DWORD>(deadline - now) : 0;
                HANDLE waits[2] = { stopEvent, ioEv };
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, rem);
                if (w != WAIT_OBJECT_0 + 1) {
                    /* AUDIT-07: дожидаемся завершения отмены IRP ядром ДО уничтожения ov/buf на стеке */
                    CancelIoEx(pipe, &ov);
                    DWORD ignored = 0;
                    GetOverlappedResult(pipe, &ov, &ignored, TRUE);
                    break;
                }
                if (!GetOverlappedResult(pipe, &ov, &got, FALSE)) {
                    break;
                }
            } else {
                break;
            }
        }
        if (got == 0) break;
        outLine.append(buf, got);
        size_t nl = outLine.find('\n');
        if (nl != std::string::npos) {
            outLine.resize(nl);
            ok = true;
            break;
        }
    }
    CloseHandle(ioEv);
    return ok || !outLine.empty();
}

bool overlappedWriteAll(HANDLE pipe, HANDLE stopEvent, const std::string &data, DWORD timeoutMs) {
    HANDLE ioEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!ioEv) return false;
    size_t sent = 0;
    const ULONGLONG deadline = GetTickCount64() + timeoutMs;
    bool ok = true;
    while (sent < data.size()) {
        OVERLAPPED ov{};
        ov.hEvent = ioEv;
        ResetEvent(ioEv);
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(data.size() - sent, 65536));
        DWORD written = 0;
        BOOL immediate = WriteFile(pipe, data.data() + sent, chunk, &written, &ov);
        if (!immediate) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                ULONGLONG now = GetTickCount64();
                DWORD rem = (now < deadline) ? static_cast<DWORD>(deadline - now) : 0;
                HANDLE waits[2] = { stopEvent, ioEv };
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, rem);
                if (w != WAIT_OBJECT_0 + 1) {
                    /* AUDIT-07: дожидаемся завершения отмены IRP ядром ДО уничтожения ov на стеке */
                    CancelIoEx(pipe, &ov);
                    DWORD ignored = 0;
                    GetOverlappedResult(pipe, &ov, &ignored, TRUE);
                    ok = false;
                    break;
                }
                if (!GetOverlappedResult(pipe, &ov, &written, FALSE)) {
                    ok = false;
                    break;
                }
            } else {
                ok = false;
                break;
            }
        }
        if (written == 0) { ok = false; break; }
        sent += written;
    }
    FlushFileBuffers(pipe);
    CloseHandle(ioEv);
    return ok;
}
} // namespace

std::wstring AppBackend::controlPipeNameW() {
#ifdef BYPASSDPI_TEST_BUILD
    wchar_t envBuf[256] = {0};
    DWORD n = GetEnvironmentVariableW(L"BYPASSDPI_CONTROL_PIPE", envBuf, static_cast<DWORD>(std::size(envBuf)));
    if (n > 9 && n < std::size(envBuf) && _wcsnicmp(envBuf, L"\\\\.\\pipe\\", 9) == 0) {
        return std::wstring(envBuf, n);
    }
#endif
    return L"\\\\.\\pipe\\BypassDPI_Control";
}

std::wstring AppBackend::controlTokenPathW() {
    std::wstring adminDir = secureAdminDataDirW();
    if (!adminDir.empty()) return adminDir + L"\\control.token";
    return appDataDirW() + L"\\control.token";
}

void AppBackend::startControlPipeServer() {
    m_ctlStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!m_ctlStopEvent) return;
    m_ctlToken = generateControlTokenHex();
    const std::wstring tokPath = controlTokenPathW();
    if (!isReparsePointPath(tokPath)) {
        atomicWriteFileUtf8(tokPath, m_ctlToken);
    }
    m_ctlThread = std::thread([this]() { controlPipeLoop(); });
}

void AppBackend::stopControlPipeServer() {
    if (m_ctlStopEvent) SetEvent(m_ctlStopEvent);
    if (m_ctlThread.joinable()) m_ctlThread.join();
    if (m_ctlStopEvent) {
        CloseHandle(m_ctlStopEvent);
        m_ctlStopEvent = nullptr;
    }
    const std::wstring tokPath = controlTokenPathW();
    if (!isReparsePointPath(tokPath)) {
        DeleteFileW(tokPath.c_str());
    }
}

void AppBackend::controlPipeLoop() {
    const std::wstring pipeName = controlPipeNameW();
    const std::wstring sddl = buildOwnerPipeSddlW();
    PSECURITY_DESCRIPTOR sd = nullptr;
    SECURITY_ATTRIBUTES sa{};
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = FALSE;
    if (ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.c_str(), SDDL_REVISION_1, &sd, nullptr)) {
        sa.lpSecurityDescriptor = sd;
    }

    HANDLE pipe = CreateNamedPipeW(
        pipeName.c_str(),
        PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | FILE_FLAG_FIRST_PIPE_INSTANCE,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
        1, 65536, 65536, 1000, sd ? &sa : nullptr);
    if (sd) LocalFree(sd);
    if (pipe == INVALID_HANDLE_VALUE) {
        return;
    }

    HANDLE connEv = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!connEv) {
        CloseHandle(pipe);
        return;
    }

    while (!m_shuttingDown.load()) {
        OVERLAPPED ov{};
        ov.hEvent = connEv;
        ResetEvent(connEv);
        BOOL connected = ConnectNamedPipe(pipe, &ov);
        if (!connected) {
            DWORD err = GetLastError();
            if (err == ERROR_IO_PENDING) {
                HANDLE waits[2] = { m_ctlStopEvent, connEv };
                DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
                if (w != WAIT_OBJECT_0 + 1) {
                    /* AUDIT-07: дожидаемся завершения отмены IRP ядром ДО уничтожения ov на стеке */
                    CancelIoEx(pipe, &ov);
                    DWORD ignored = 0;
                    GetOverlappedResult(pipe, &ov, &ignored, TRUE);
                    break;
                }
                DWORD dummy = 0;
                if (!GetOverlappedResult(pipe, &ov, &dummy, FALSE)) {
                    DisconnectNamedPipe(pipe);
                    continue;
                }
            } else if (err != ERROR_PIPE_CONNECTED) {
                if (m_shuttingDown.load()) break;
                Sleep(50);
                continue;
            }
        }

        std::string req;
        if (overlappedReadLine(pipe, m_ctlStopEvent, req, 5000)) {
            std::string resp = handleControlRequest(req);
            resp.push_back('\n');
            overlappedWriteAll(pipe, m_ctlStopEvent, resp, 5000);
        }
        DisconnectNamedPipe(pipe);
    }

    CloseHandle(connEv);
    CloseHandle(pipe);
}

std::string AppBackend::handleControlRequest(const std::string &requestJson) {
    try {
        json j = json::parse(requestJson);
        if (!j.is_object()) {
            return json({ {"ok", false}, {"error", "invalid_json_object"} }).dump();
        }
        const std::string tok = j.value("token", "");
        if (!constantTimeEquals(tok, m_ctlToken)) {
            return json({ {"ok", false}, {"error", "unauthorized"} }).dump();
        }
        const std::string cmd = j.value("cmd", "");

        if (cmd == "ping") {
            return json({
                {"ok", true},
                {"version", appVersionString()},
                {"pid", static_cast<unsigned long>(GetCurrentProcessId())}
            }).dump();
        }

        if (cmd == "get_status") {
            engine_stats_t es{};
            engine_get_stats(&es);
            bool svcInstalled = false, svcRunning = false;
            BypassService::queryStatus(svcInstalled, svcRunning);
            json st;
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                st = {
                    {"ok", true},
                    {"version", appVersionString()},
                    {"pid", static_cast<unsigned long>(GetCurrentProcessId())},
                    {"engine_running", engine_is_running() != 0},
                    {"desired_running", m_desiredBypassRunning.load()},
                    {"tg_running", m_tgRunning.load()},
                    {"tg_port", m_cfg.tg_port},
                    {"autotest_running", m_autoTestRunning.load()},
                    {"diag_running", m_diagRunning.load()},
                    {"lua_active", engine_lua_is_active() != 0},
                    {"active_lua_script", m_cfg.active_lua_script},
                    {"active_preset", m_cfg.active_preset},
                    {"cmdline", CmdlineParser::format(m_strategy)},
                    {"doh", {
                        {"active_id", m_cfg.doh_active_id},
                        {"last_id", m_cfg.doh_last_id},
                        {"busy", m_dohBusy.load()},
                        {"has_backup", !m_cfg.doh_backup.empty()}
                    }},
                    {"stats", {
                        {"packets_processed", es.packets_processed},
                        {"packets_modified", es.packets_modified},
                        {"bytes_processed", es.bytes_processed},
                        {"quic_packets_blocked", es.quic_packets_blocked}
                    }},
                    {"service", {
                        {"installed", svcInstalled},
                        {"running", svcRunning}
                    }}
                };
            }
            return st.dump();
        }

        if (cmd == "get_logs") {
            int limit = std::clamp(j.value("limit", 80), 1, 250);
            json arr = json::array();
            {
                std::lock_guard<std::mutex> lk(m_logMutex);
                size_t total = m_recentLogs.size();
                size_t start = (total > static_cast<size_t>(limit)) ? (total - static_cast<size_t>(limit)) : 0;
                for (size_t i = start; i < total; ++i) {
                    const auto &e = m_recentLogs[i];
                    arr.push_back({ {"level", e.level}, {"time", e.time}, {"msg", e.msg} });
                }
            }
            return json({ {"ok", true}, {"items", arr} }).dump();
        }

        if (cmd == "get_autotest") {
            std::string raw;
            {
                std::lock_guard<std::mutex> lk(m_lastEventsMutex);
                raw = m_lastAutoTestEvent;
            }
            json ev = nullptr;
            if (!raw.empty()) {
                try { ev = json::parse(raw); } catch (...) {}
            }
            return json({ {"ok", true}, {"running", m_autoTestRunning.load()}, {"last_event", ev} }).dump();
        }

        if (cmd == "get_diag") {
            std::string raw;
            {
                std::lock_guard<std::mutex> lk(m_lastEventsMutex);
                raw = m_lastDiagEvent;
            }
            json ev = nullptr;
            if (!raw.empty()) {
                try { ev = json::parse(raw); } catch (...) {}
            }
            return json({ {"ok", true}, {"running", m_diagRunning.load()}, {"last_event", ev} }).dump();
        }

        if (cmd == "start") {
            startBypass();
            return json({ {"ok", true}, {"desired_running", true} }).dump();
        }
        if (cmd == "stop") {
            stopBypass();
            return json({ {"ok", true}, {"desired_running", false} }).dump();
        }
        if (cmd == "toggle") {
            toggleBypass();
            return json({ {"ok", true}, {"desired_running", m_desiredBypassRunning.load()} }).dump();
        }
        if (cmd == "tg_toggle") {
            toggleTelegram();
            return json({ {"ok", true}, {"tg_running", m_tgRunning.load()} }).dump();
        }
        if (cmd == "run_diag") {
            runDiagnosticsAsync();
            return json({ {"ok", true}, {"diag_running", true} }).dump();
        }

        if (cmd == "set_preset") {
            int idx = j.value("index", -1);
            const int cnt = static_cast<int>(CmdlineParser::presets().size());
            if (idx < 0 || idx >= cnt) {
                return json({ {"ok", false}, {"error", "invalid_preset_index"} }).dump();
            }
            handleMessage(json({ {"cmd", "set_preset"}, {"index", idx} }).dump());
            return json({ {"ok", true}, {"index", idx}, {"name", CmdlineParser::presets()[static_cast<size_t>(idx)].name} }).dump();
        }

        if (cmd == "apply_cmdline") {
            std::string line = j.value("cmdline", "");
            strategy_t parsed{};
            std::string err;
            if (!CmdlineParser::parse(line, &parsed, &err)) {
                return json({ {"ok", false}, {"error", err} }).dump();
            }
            bool autoStart = j.value("start", false);
            handleMessage(json({ {"cmd", "apply_cmdline"}, {"cmdline", line}, {"start", autoStart} }).dump());
            return json({ {"ok", true}, {"cmdline", CmdlineParser::format(parsed)} }).dump();
        }

        if (cmd == "lua_select") {
            std::string name = j.value("name", "");
            if (name.empty()) {
                handleMessage(json({ {"cmd", "lua_apply"}, {"code", ""}, {"name", ""} }).dump());
                return json({ {"ok", true}, {"active_lua_script", ""} }).dump();
            }
            std::string safeName = sanitizeScriptFilename(name);
            if (safeName.empty()) {
                return json({ {"ok", false}, {"error", "invalid_script_name"} }).dump();
            }
            std::wstring path = resolveScriptPathW(safeName);
            if (path.empty() || GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
                return json({ {"ok", false}, {"error", "script_not_found"} }).dump();
            }
            std::string code = readFileUtf8(path);
            handleMessage(json({ {"cmd", "lua_apply"}, {"code", code}, {"name", safeName} }).dump());
            return json({ {"ok", true}, {"active_lua_script", safeName}, {"lua_active", engine_lua_is_active() != 0} }).dump();
        }

        if (cmd == "autotest_start") {
            json fwd = {
                {"cmd", "autotest_start"},
                {"hosts", j.value("hosts", "")},
                {"suite", std::clamp(j.value("suite", 1), 0, 3)},
                {"quick", j.value("quick", false)},
                {"fast_stop", j.value("fast_stop", true)}
            };
            handleMessage(fwd.dump());
            return json({ {"ok", true}, {"autotest_running", true} }).dump();
        }
        if (cmd == "autotest_stop") {
            handleMessage(json({ {"cmd", "autotest_stop"} }).dump());
            return json({ {"ok", true} }).dump();
        }
        if (cmd == "doh_apply") {
            std::string pid = j.value("provider", "");
            if (findDohProvider(pid) == nullptr) {
                return json({ {"ok", false}, {"error", "unknown_doh_provider"} }).dump();
            }
            applySystemDohAsync(pid);
            return json({ {"ok", true}, {"provider", pid} }).dump();
        }
        if (cmd == "doh_restore") {
            restoreSystemDohAsync();
            return json({ {"ok", true} }).dump();
        }

        if (cmd == "get_lists") {
            std::lock_guard<std::mutex> lk(m_cfgMutex);
            int userDom = 0, userIp = 0;
            {
                std::istringstream iss(m_cfg.hostlist);
                std::string ln;
                while (std::getline(iss, ln)) {
                    if (!trimStr(ln).empty() && trimStr(ln)[0] != '#') userDom++;
                }
            }
            {
                std::istringstream iss(m_cfg.ip_ranges);
                std::string ln;
                while (std::getline(iss, ln)) {
                    if (!trimStr(ln).empty() && trimStr(ln)[0] != '#') userIp++;
                }
            }
            return json({
                {"ok", true},
                {"hostlist", m_cfg.hostlist},
                {"ip_ranges", m_cfg.ip_ranges},
                {"counts", {
                    {"user_domains", userDom},
                    {"ext_domains", m_extDomainCount.load()},
                    {"user_ips", userIp},
                    {"ext_ips", m_extIpCount.load()}
                }}
            }).dump();
        }

        if (cmd == "add_host" || cmd == "remove_host") {
            std::string dom = lowerStr(trimStr(j.value("domain", "")));
            if (!CmdlineParser::isValidFakeHost(dom)) {
                return json({ {"ok", false}, {"error", "invalid_domain"} }).dump();
            }
            bool changed = false;
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                std::vector<std::string> lines;
                std::istringstream iss(m_cfg.hostlist);
                std::string ln;
                bool exists = false;
                while (std::getline(iss, ln)) {
                    std::string t = trimStr(ln);
                    if (t.empty()) continue;
                    if (_stricmp(t.c_str(), dom.c_str()) == 0) {
                        exists = true;
                        if (cmd == "remove_host") {
                            changed = true;
                            continue;
                        }
                    }
                    lines.push_back(t);
                }
                if (cmd == "add_host" && !exists) {
                    lines.push_back(dom);
                    changed = true;
                }
                if (changed) {
                    std::string joined;
                    for (size_t i = 0; i < lines.size(); ++i) {
                        if (i) joined += "\n";
                        joined += lines[i];
                    }
                    m_cfg.hostlist = std::move(joined);
                    saveConfigLocked();
                }
            }
            if (changed) {
                applyListsToCoreAsync();
                pushFullState();
            }
            return json({ {"ok", true}, {"domain", dom}, {"changed", changed} }).dump();
        }

        if (cmd == "lua_test") {
            std::string code = j.value("code", "");
            if (code.empty()) {
                std::string name = sanitizeScriptFilename(j.value("name", ""));
                if (name.empty()) {
                    return json({ {"ok", false}, {"error", "missing_code_or_name"} }).dump();
                }
                std::wstring path = resolveScriptPathW(name);
                if (path.empty() || GetFileAttributesW(path.c_str()) == INVALID_FILE_ATTRIBUTES) {
                    return json({ {"ok", false}, {"error", "script_not_found"} }).dump();
                }
                code = readFileUtf8(path);
            }
            std::vector<std::string> domains;
            if (j.contains("domains") && j["domains"].is_array()) {
                for (const auto &it : j["domains"]) {
                    if (it.is_string() && domains.size() < 24) {
                        domains.push_back(it.get<std::string>());
                    }
                }
            }
            if (domains.empty()) {
                domains = { "rr1---sn.googlevideo.com", "www.youtube.com", "discord.com",
                            "roblox.com", "cloudflare-dns.com", "chatgpt.com", "example.org" };
            }
            strategy_t baseStrat{};
            {
                std::lock_guard<std::mutex> lk(m_cfgMutex);
                baseStrat = m_strategy;
            }
            json results = json::array();
            for (const auto &d : domains) {
                strategy_t outStrat{};
                int act = 0;
                char errBuf[256] = {0};
                int ok = engine_lua_dry_run_tls(code.c_str(), d.c_str(), &baseStrat, &outStrat, &act, errBuf, sizeof(errBuf));
                if (!ok) {
                    return json({ {"ok", false}, {"error", errBuf}, {"domain", d} }).dump();
                }
                const char *actStr = "fallthrough";
                if (act == 1) actStr = "pass";
                else if (act == 2) actStr = "drop";
                else if (act == 3) actStr = "strategy";
                results.push_back({
                    {"domain", d},
                    {"action", actStr},
                    {"cmdline", (act == 3) ? CmdlineParser::format(outStrat) : ""}
                });
            }
            return json({ {"ok", true}, {"results", results} }).dump();
        }

        return json({ {"ok", false}, {"error", "unknown_or_disallowed_cmd"} }).dump();
    } catch (...) {
        return json({ {"ok", false}, {"error", "parse_error"} }).dump();
    }
}

#ifdef BYPASSDPI_TEST_BUILD
void AppBackend::setTestProcessHook(TestProcessHook hook) {
    std::lock_guard<std::mutex> lk(g_testHookMutex);
    g_testProcessHook = std::move(hook);
}

void AppBackend::setTestAdaptersHook(TestAdaptersHook hook) {
    std::lock_guard<std::mutex> lk(g_testHookMutex);
    g_testAdaptersHook = std::move(hook);
}

void AppBackend::waitBackgroundIdleForTest(DWORD maxMs) {
    ULONGLONG t0 = GetTickCount64();
    while ((GetTickCount64() - t0) < maxMs) {
        bool busy = m_dohBusy.load() || m_autoTestRunning.load() || m_svcBusy.load() || m_diagRunning.load();
        if (!busy) {
            std::lock_guard<std::mutex> lk(m_bgMutex);
            reapFinishedBgLocked();
            if (m_bgThreads.empty()) return;
        }
        Sleep(15);
    }
}
#endif
