#ifndef UNICODE
#define UNICODE
#endif
#ifndef _UNICODE
#define _UNICODE
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif

#include <windows.h>
#include <windowsx.h>
#include <dwmapi.h>
#include <shellapi.h>
#include <shlobj.h>
#include <objbase.h>
#include <WebView2.h>

#include "app_backend.h"
#include "app_messages.h"
#include "service_win32.h"
#include "resource.h"

#include <atomic>
#include <cmath>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "comdlg32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "user32.lib")

namespace {

constexpr wchar_t kWndClass[] = L"BypassDPI_WebView2_Main";

constexpr UINT_PTR TIMER_POLL_STATS    = 1;
constexpr UINT_PTR TIMER_UNLOAD_WEBVIEW = 2;

constexpr UINT ID_TRAY_SHOW      = 1001;
constexpr UINT ID_TRAY_BYPASS    = 1002;
constexpr UINT ID_TRAY_TG        = 1003;
constexpr UINT ID_TRAY_AUTOSTART = 1004;
constexpr UINT ID_TRAY_CLOSE2TR  = 1005;
constexpr UINT ID_TRAY_QUIT      = 1006;

/* Минималистичная реализация COM callback без ATL/WRL */
template <typename Interface, typename... Args>
class ComCallback final : public Interface {
public:
    using Fn = std::function<HRESULT(Args...)>;
    explicit ComCallback(Fn fn) : m_ref(1), m_fn(std::move(fn)) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void **ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == __uuidof(Interface)) {
            *ppv = static_cast<Interface*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(InterlockedIncrement(&m_ref)); }
    ULONG STDMETHODCALLTYPE Release() override {
        LONG r = InterlockedDecrement(&m_ref);
        if (r == 0) delete this;
        return static_cast<ULONG>(r);
    }
    HRESULT STDMETHODCALLTYPE Invoke(Args... args) override {
        return m_fn ? m_fn(args...) : S_OK;
    }
private:
    volatile LONG m_ref;
    Fn m_fn;
};

HINSTANCE g_hInst = nullptr;
HWND g_hwnd = nullptr;
std::unique_ptr<AppBackend> g_backend;

ICoreWebView2Environment *g_wvEnv = nullptr;
ICoreWebView2Controller  *g_wvController = nullptr;
ICoreWebView2            *g_wv = nullptr;
std::atomic<bool>         g_wvReady{false};
EventRegistrationToken    g_msgToken{};
EventRegistrationToken    g_navToken{};
EventRegistrationToken    g_frameNavToken{};
EventRegistrationToken    g_newWinToken{};
bool g_wvCreating = false;
uint64_t g_wvGeneration = 0;
bool g_quitting = false;

bool isTrustedWebViewUri(LPCWSTR uri) {
    if (!uri || !uri[0]) return false;
    /* AUDIT-21: NavigateToString использует about:blank; произвольные data:text/html запрещены */
    return (_wcsicmp(uri, L"about:blank") == 0);
}
bool g_trayHintShown = false;
HICON g_trayIconHandle = nullptr;
NOTIFYICONDATAW g_nid{};

std::mutex g_jsQueueMutex;
std::deque<std::string> g_jsQueue;

std::wstring loadEmbeddedHtmlW() {
    HRSRC hRes = FindResourceW(nullptr, MAKEINTRESOURCEW(IDR_WEB_UI), RT_RCDATA);
    if (!hRes) return L"<html><body style='background:#090B10;color:#fff'>Missing UI resource</body></html>";
    HGLOBAL hData = LoadResource(nullptr, hRes);
    if (!hData) return {};
    DWORD sz = SizeofResource(nullptr, hRes);
    const char *ptr = static_cast<const char*>(LockResource(hData));
    if (!ptr || sz == 0) return {};
    std::string utf8(ptr, sz);
    return AppBackend::utf8ToWide(utf8);
}

std::wstring webViewUserDataDir() {
    /* WebView2 (msedgewebview2.exe) запускает дочерние процессы в AppContainer / Low-Integrity песочнице,
     * которая НЕ имеет прав чтения/записи в Admin-only %ProgramData%\BypassDPI\WebView2.
     * Поэтому UserData храним строго в профиле пользователя %LOCALAPPDATA%\BypassDPI\WebView2
     * с проверкой на reparse points (без относительного .\WebView2Data). */
    wchar_t path[MAX_PATH] = {0};
    if (SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_LOCAL_APPDATA, nullptr, 0, path))) {
        std::wstring base = std::wstring(path) + L"\\BypassDPI";
        CreateDirectoryW(base.c_str(), nullptr);
        std::wstring d = base + L"\\WebView2";
        CreateDirectoryW(d.c_str(), nullptr);
        if (!AppBackend::isReparsePointPath(base) && !AppBackend::isReparsePointPath(d)) {
            return d;
        }
    }
    wchar_t tmp[MAX_PATH] = {0};
    DWORD tn = GetTempPathW(MAX_PATH, tmp);
    if (tn > 0 && tn < MAX_PATH) {
        std::wstring d = std::wstring(tmp, tn) + L"BypassDPI_WebView2";
        CreateDirectoryW(d.c_str(), nullptr);
        if (!AppBackend::isReparsePointPath(d)) {
            return d;
        }
    }
    return {};
}

HICON loadStatusTrayIcon(bool bypassOn, bool tgOn) {
    const UINT resId = bypassOn ? IDI_TRAY_ON : (tgOn ? IDI_TRAY_TG : IDI_TRAY_OFF);
    int cx = GetSystemMetrics(SM_CXSMICON);
    int cy = GetSystemMetrics(SM_CYSMICON);
    if (cx <= 0) cx = 16;
    if (cy <= 0) cy = 16;
    HINSTANCE mod = g_hInst ? g_hInst : GetModuleHandleW(nullptr);
    HICON hIcon = static_cast<HICON>(LoadImageW(
        mod, MAKEINTRESOURCEW(resId), IMAGE_ICON, cx, cy, LR_DEFAULTCOLOR));
    if (hIcon) return hIcon;
    HICON fallback = static_cast<HICON>(LoadImageW(
        mod, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON, cx, cy, LR_DEFAULTCOLOR));
    return fallback ? fallback : LoadIconW(nullptr, IDI_APPLICATION);
}

void updateTrayIconVisuals() {
    if (!g_hwnd || !g_backend) return;
    bool bypassOn = g_backend->isBypassRunning();
    bool tgOn = g_backend->isTelegramRunning();

    HICON newIcon = loadStatusTrayIcon(bypassOn, tgOn);
    if (g_trayIconHandle) DestroyIcon(g_trayIconHandle);
    g_trayIconHandle = newIcon;

    bool ru = (g_backend->language() == "ru");
    std::wstring tip = ru
        ? (std::wstring(L"BypassDPI 3.2 — ") + (bypassOn ? L"Защита ВКЛ" : L"Защита ВЫКЛ") +
           L" | Telegram: " + (tgOn ? L"ВКЛ" : L"ВЫКЛ"))
        : (std::wstring(L"BypassDPI 3.2 — ") + (bypassOn ? L"Bypass ON" : L"Bypass OFF") +
           L" | Telegram: " + (tgOn ? L"ON" : L"OFF"));

    g_nid.hIcon = g_trayIconHandle;
    wcsncpy_s(g_nid.szTip, tip.c_str(), _TRUNCATE);
    g_nid.uFlags = NIF_ICON | NIF_TIP;
    Shell_NotifyIconW(NIM_MODIFY, &g_nid);
}

void flushJsQueue() {
    if (!g_wv) return; /* Не уничтожаем события пока WebView2 выгружен в трее или создаётся */
    std::deque<std::string> batch;
    {
        std::lock_guard<std::mutex> lk(g_jsQueueMutex);
        batch.swap(g_jsQueue);
    }
    for (const auto &s : batch) {
        std::wstring ws = AppBackend::utf8ToWide(s);
        g_wv->PostWebMessageAsJson(ws.c_str());
    }
}

COREWEBVIEW2_COLOR themeBackgroundColor() {
    std::string th = g_backend ? g_backend->theme() : "obsidian";
    if (th == "light")  return { 255, 243, 246, 251 };
    if (th == "purple") return { 255, 11, 7, 24 };
    if (th == "anime")  return { 255, 17, 10, 22 };
    if (th == "cyber")  return { 255, 6, 7, 13 };
    if (th == "ocean")  return { 255, 7, 14, 26 };
    return { 255, 7, 9, 15 };
}

void applyWindowTheme() {
    if (!g_hwnd) return;
    std::string th = g_backend ? g_backend->theme() : "obsidian";
    BOOL dark = (th == "light") ? FALSE : TRUE;
    DwmSetWindowAttribute(g_hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));
    if (g_wvController) {
        ICoreWebView2Controller2 *ctrl2 = nullptr;
        if (SUCCEEDED(g_wvController->QueryInterface(IID_PPV_ARGS(&ctrl2))) && ctrl2) {
            ctrl2->put_DefaultBackgroundColor(themeBackgroundColor());
            ctrl2->Release();
        }
    }
}

void resizeWebView() {
    if (!g_wvController || !g_hwnd) return;
    RECT rc{};
    GetClientRect(g_hwnd, &rc);
    g_wvController->put_Bounds(rc);
}

void unloadWebViewToSaveRam() {
    ++g_wvGeneration; /* Инвалидируем любые in-flight async COM-колбэки создания WebView2 (BDPI-049) */
    g_wvReady.store(false, std::memory_order_release);
    if (g_wv) {
        g_wv->remove_WebMessageReceived(g_msgToken);
        g_wv->remove_NavigationStarting(g_navToken);
        g_wv->remove_FrameNavigationStarting(g_frameNavToken);
        g_wv->remove_NewWindowRequested(g_newWinToken);
        g_wv->Release();
        g_wv = nullptr;
    }
    if (g_wvController) {
        g_wvController->Close();
        g_wvController->Release();
        g_wvController = nullptr;
    }
    if (g_wvEnv) {
        g_wvEnv->Release();
        g_wvEnv = nullptr;
    }
    g_wvCreating = false;
    {
        std::lock_guard<std::mutex> lk(g_jsQueueMutex);
        g_jsQueue.clear();
    }
    /* Сбрасываем working set процесса — в трее остаётся ~4-6 МБ RAM! */
    SetProcessWorkingSetSize(GetCurrentProcess(), static_cast<SIZE_T>(-1), static_cast<SIZE_T>(-1));
}

void createWebView() {
    if (g_wv || g_wvCreating || !g_hwnd || g_quitting) return;
    g_wvCreating = true;
    const uint64_t gen = ++g_wvGeneration;

    std::wstring userData = webViewUserDataDir();
    if (userData.empty()) {
        g_wvCreating = false;
        return;
    }
    auto *envHandler = new ComCallback<ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler, HRESULT, ICoreWebView2Environment*>(
        [gen](HRESULT hr, ICoreWebView2Environment *env) -> HRESULT {
            if (gen != g_wvGeneration || FAILED(hr) || !env || g_quitting || !IsWindowVisible(g_hwnd)) {
                if (gen == g_wvGeneration) g_wvCreating = false;
                if (gen == g_wvGeneration && FAILED(hr) && !g_quitting) {
                    MessageBoxW(g_hwnd,
                        L"Microsoft Edge WebView2 Runtime не найден.\nУстановите его с https://developer.microsoft.com/microsoft-edge/webview2/",
                        L"BypassDPI 3.2", MB_ICONERROR | MB_OK);
                }
                return S_OK;
            }
            if (g_wvEnv) {
                g_wvEnv->Release();
                g_wvEnv = nullptr;
            }
            g_wvEnv = env;
            g_wvEnv->AddRef();

            auto *ctrlHandler = new ComCallback<ICoreWebView2CreateCoreWebView2ControllerCompletedHandler, HRESULT, ICoreWebView2Controller*>(
                [gen](HRESULT hr2, ICoreWebView2Controller *ctrl) -> HRESULT {
                    if (gen != g_wvGeneration || FAILED(hr2) || !ctrl || g_quitting || !IsWindowVisible(g_hwnd)) {
                        if (ctrl) ctrl->Close();
                        if (gen == g_wvGeneration) g_wvCreating = false;
                        return S_OK;
                    }
                    g_wvCreating = false;
                    if (g_wvController) {
                        g_wvController->Close();
                        g_wvController->Release();
                        g_wvController = nullptr;
                    }
                    g_wvController = ctrl;
                    g_wvController->AddRef();
                    g_wvController->get_CoreWebView2(&g_wv);

                    /* Убираем вспышку фоном под текущую тему */
                    applyWindowTheme();

                    if (g_wv) {
                        ICoreWebView2Settings *settings = nullptr;
                        if (SUCCEEDED(g_wv->get_Settings(&settings)) && settings) {
                            settings->put_AreDevToolsEnabled(FALSE);
                            settings->put_AreDefaultContextMenusEnabled(FALSE);
                            settings->put_IsStatusBarEnabled(FALSE);
                            settings->put_IsZoomControlEnabled(FALSE);
                            settings->put_AreHostObjectsAllowed(FALSE);
                            ICoreWebView2Settings3 *s3 = nullptr;
                            if (SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&s3))) && s3) {
                                s3->put_AreBrowserAcceleratorKeysEnabled(FALSE);
                                s3->Release();
                            }
                            settings->Release();
                        }

                        /* BDPI-043: запрещаем любую внешнюю навигацию и всплывающие окна в повышенном WebView2 */
                        auto *navHandler = new ComCallback<ICoreWebView2NavigationStartingEventHandler, ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs*>(
                            [](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs *args) -> HRESULT {
                                LPWSTR uri = nullptr;
                                bool allowed = false;
                                if (SUCCEEDED(args->get_Uri(&uri)) && uri) {
                                    allowed = isTrustedWebViewUri(uri);
                                    CoTaskMemFree(uri);
                                }
                                if (!allowed) {
                                    args->put_Cancel(TRUE);
                                }
                                return S_OK;
                            });
                        g_wv->add_NavigationStarting(navHandler, &g_navToken);
                        navHandler->Release();

                        /* AUDIT-21: запрещаем любую навигацию во фреймах (iframe) */
                        auto *frameNavHandler = new ComCallback<ICoreWebView2NavigationStartingEventHandler, ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs*>(
                            [](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs *args) -> HRESULT {
                                args->put_Cancel(TRUE);
                                return S_OK;
                            });
                        g_wv->add_FrameNavigationStarting(frameNavHandler, &g_frameNavToken);
                        frameNavHandler->Release();

                        auto *newWinHandler = new ComCallback<ICoreWebView2NewWindowRequestedEventHandler, ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs*>(
                            [](ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs *args) -> HRESULT {
                                args->put_Handled(TRUE);
                                return S_OK;
                            });
                        g_wv->add_NewWindowRequested(newWinHandler, &g_newWinToken);
                        newWinHandler->Release();

                        auto *msgHandler = new ComCallback<ICoreWebView2WebMessageReceivedEventHandler, ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs*>(
                            [](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs *args) -> HRESULT {
                                LPWSTR src = nullptr;
                                bool trusted = false;
                                if (SUCCEEDED(args->get_Source(&src)) && src) {
                                    trusted = isTrustedWebViewUri(src);
                                    CoTaskMemFree(src);
                                }
                                if (!trusted) return S_OK;

                                LPWSTR raw = nullptr;
                                if (SUCCEEDED(args->TryGetWebMessageAsString(&raw)) && raw) {
                                    std::string utf8 = AppBackend::wideToUtf8(raw);
                                    CoTaskMemFree(raw);
                                    if (g_backend) g_backend->handleMessage(utf8);
                                }
                                return S_OK;
                            });
                        g_wv->add_WebMessageReceived(msgHandler, &g_msgToken);
                        msgHandler->Release();

                        resizeWebView();
                        g_wvController->put_IsVisible(TRUE);

                        std::wstring html = loadEmbeddedHtmlW();
                        g_wvReady.store(true, std::memory_order_release);
                        g_wv->NavigateToString(html.c_str());
                    }
                    return S_OK;
                });

            HRESULT hrCtrl = g_wvEnv->CreateCoreWebView2Controller(g_hwnd, ctrlHandler);
            ctrlHandler->Release();
            if (FAILED(hrCtrl) && gen == g_wvGeneration) {
                g_wvCreating = false;
            }
            return S_OK;
        });

    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(nullptr, userData.c_str(), nullptr, envHandler);
    envHandler->Release();
    if (FAILED(hr)) {
        g_wvCreating = false;
        MessageBoxW(g_hwnd,
            L"Не удалось инициализировать WebView2 Runtime.\nСкачайте Evergreen Runtime: https://developer.microsoft.com/microsoft-edge/webview2/",
            L"BypassDPI 3.2", MB_ICONERROR | MB_OK);
    }
}

void hideToTray(bool showBalloon) {
    if (!g_hwnd) return;
    ShowWindow(g_hwnd, SW_HIDE);
    /* Через 3 секунды в трее полностью выгружаем WebView2 -> RAM падает до ~4-6 МБ! */
    SetTimer(g_hwnd, TIMER_UNLOAD_WEBVIEW, 3000, nullptr);

    if (showBalloon && !g_trayHintShown && g_backend) {
        g_trayHintShown = true;
        bool ru = (g_backend->language() == "ru");
        g_nid.uFlags = NIF_INFO;
        wcsncpy_s(g_nid.szInfoTitle, L"BypassDPI 3.2", _TRUNCATE);
        wcsncpy_s(g_nid.szInfo,
                  ru ? L"Свёрнуто в трей (режим экономии памяти ~5 МБ). Защита и Telegram продолжают работать!"
                     : L"Minimized to tray (low-RAM mode ~5 MB). Protection & Telegram keep running!",
                  _TRUNCATE);
        g_nid.dwInfoFlags = NIIF_INFO;
        Shell_NotifyIconW(NIM_MODIFY, &g_nid);
    }
}

void showFromTray() {
    if (!g_hwnd) return;
    const bool wasHidden = (!IsWindowVisible(g_hwnd) || IsIconic(g_hwnd));
    KillTimer(g_hwnd, TIMER_UNLOAD_WEBVIEW);
    ShowWindow(g_hwnd, SW_SHOW);
    if (IsIconic(g_hwnd)) ShowWindow(g_hwnd, SW_RESTORE);
    SetForegroundWindow(g_hwnd);
    if (!g_wv && !g_wvCreating) {
        createWebView();
    } else if (wasHidden && g_backend) {
        /* Обновляем статистику и логи без pushFullState(), чтобы не затирать несохранённый ввод в полях */
        g_backend->pollTick();
    }
}

void showTrayContextMenu() {
    if (!g_hwnd || !g_backend) return;
    HMENU menu = CreatePopupMenu();
    bool ru = (g_backend->language() == "ru");
    bool bypassOn = g_backend->isBypassRunning();
    bool tgOn = g_backend->isTelegramRunning();
    bool autoRun = g_backend->isAutoTestRunning();

    AppendMenuW(menu, MF_STRING, ID_TRAY_SHOW,
                ru ? L"Показать / Скрыть окно" : L"Show / Hide window");
    AppendMenuW(menu, MF_STRING | (autoRun ? MF_GRAYED : 0), ID_TRAY_BYPASS,
                bypassOn ? (ru ? L"Выключить обход сайтов" : L"Disable site bypass")
                         : (ru ? L"Включить обход сайтов" : L"Enable site bypass"));
    AppendMenuW(menu, MF_STRING, ID_TRAY_TG,
                tgOn ? (ru ? L"Выключить обход Telegram" : L"Disable Telegram bypass")
                     : (ru ? L"Включить обход Telegram" : L"Enable Telegram bypass"));
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING | (g_backend->windowsAutoStart() ? MF_CHECKED : 0), ID_TRAY_AUTOSTART,
                ru ? L"Запускать с Windows (в трее)" : L"Start with Windows (in tray)");
    AppendMenuW(menu, MF_STRING | (g_backend->closeToTray() ? MF_CHECKED : 0), ID_TRAY_CLOSE2TR,
                ru ? L"Сворачивать в трей при закрытии" : L"Minimize to tray on close");
    AppendMenuW(menu, MF_SEPARATOR, 0, nullptr);
    AppendMenuW(menu, MF_STRING, ID_TRAY_QUIT, ru ? L"Выход" : L"Quit");

    POINT pt{};
    GetCursorPos(&pt);
    SetForegroundWindow(g_hwnd);
    UINT cmd = TrackPopupMenu(menu, TPM_RETURNCMD | TPM_RIGHTBUTTON, pt.x, pt.y, 0, g_hwnd, nullptr);
    DestroyMenu(menu);

    switch (cmd) {
        case ID_TRAY_SHOW:
            if (IsWindowVisible(g_hwnd) && !IsIconic(g_hwnd)) hideToTray(false);
            else showFromTray();
            break;
        case ID_TRAY_BYPASS:
            if (!autoRun) g_backend->toggleBypass();
            break;
        case ID_TRAY_TG:
            g_backend->toggleTelegram();
            break;
        case ID_TRAY_AUTOSTART:
            g_backend->setAutoStart(!g_backend->windowsAutoStart());
            break;
        case ID_TRAY_CLOSE2TR:
            g_backend->setCloseToTray(!g_backend->closeToTray());
            break;
        case ID_TRAY_QUIT:
            g_quitting = true;
            DestroyWindow(g_hwnd);
            break;
        default: break;
    }
}

LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    switch (msg) {
        case WM_NCCALCSIZE: {
            if (wParam == TRUE) {
                if (IsZoomed(hwnd)) {
                    auto *p = reinterpret_cast<NCCALCSIZE_PARAMS*>(lParam);
                    HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
                    MONITORINFO mi{ sizeof(mi) };
                    if (GetMonitorInfoW(mon, &mi)) {
                        p->rgrc[0] = mi.rcWork;
                    }
                }
                return 0;
            }
            break;
        }
        case WM_NCHITTEST: {
            if (!IsZoomed(hwnd)) {
                RECT rc{};
                GetWindowRect(hwnd, &rc);
                int x = GET_X_LPARAM(lParam);
                int y = GET_Y_LPARAM(lParam);
                const int b = 6;
                bool l = x < rc.left + b, r = x >= rc.right - b;
                bool t = y < rc.top + b,  bt = y >= rc.bottom - b;
                if (t && l) return HTTOPLEFT;
                if (t && r) return HTTOPRIGHT;
                if (bt && l) return HTBOTTOMLEFT;
                if (bt && r) return HTBOTTOMRIGHT;
                if (l) return HTLEFT;
                if (r) return HTRIGHT;
                if (t) return HTTOP;
                if (bt) return HTBOTTOM;
            }
            return HTCLIENT;
        }
        case WM_GETMINMAXINFO: {
            auto *mmi = reinterpret_cast<MINMAXINFO*>(lParam);
            mmi->ptMinTrackSize.x = 760;
            mmi->ptMinTrackSize.y = 520;
            HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTONEAREST);
            MONITORINFO mi{ sizeof(mi) };
            if (GetMonitorInfoW(mon, &mi)) {
                mmi->ptMaxPosition.x = mi.rcWork.left - mi.rcMonitor.left;
                mmi->ptMaxPosition.y = mi.rcWork.top - mi.rcMonitor.top;
                mmi->ptMaxSize.x = mi.rcWork.right - mi.rcWork.left;
                mmi->ptMaxSize.y = mi.rcWork.bottom - mi.rcWork.top;
            }
            return 0;
        }
        case WM_SIZE:
            resizeWebView();
            return 0;
        case WM_TIMER:
            if (wParam == TIMER_POLL_STATS) {
                if (g_backend && g_wv && IsWindowVisible(hwnd)) {
                    g_backend->pollTick();
                }
            } else if (wParam == TIMER_UNLOAD_WEBVIEW) {
                KillTimer(hwnd, TIMER_UNLOAD_WEBVIEW);
                if (!IsWindowVisible(hwnd) && !g_quitting) {
                    unloadWebViewToSaveRam();
                }
            }
            return 0;
        case WM_JS_FLUSH:
            flushJsQueue();
            return 0;
        case WM_TRAY_UPDATE:
            updateTrayIconVisuals();
            return 0;
        case WM_HIDE_TO_TRAY:
            hideToTray(true);
            return 0;
        case WM_START_DRAG:
            ReleaseCapture();
            SendMessageW(hwnd, WM_NCLBUTTONDOWN, HTCAPTION, 0);
            return 0;
        case WM_THEME_UPDATE:
            applyWindowTheme();
            return 0;
        case WM_RESTORE_WINDOW:
            showFromTray();
            return 0;
        case WM_APP_QUIT:
            g_quitting = true;
            DestroyWindow(hwnd);
            return 0;
        case WM_TRAY_CALLBACK:
            if (LOWORD(lParam) == WM_LBUTTONUP || LOWORD(lParam) == WM_LBUTTONDBLCLK) {
                showFromTray();
            } else if (LOWORD(lParam) == WM_RBUTTONUP) {
                showTrayContextMenu();
            }
            return 0;
        case WM_QUERYENDSESSION:
            return TRUE;
        case WM_ENDSESSION:
            if (wParam) {
                g_quitting = true;
                if (g_backend) {
                    g_backend->requestFastShutdown();
                } else {
                    engine_cancel_http();
                }
                PostQuitMessage(0);
            }
            return 0;
        case WM_CLOSE:
            if (!g_quitting && g_backend && g_backend->closeToTray() &&
                (g_backend->isBypassRunning() || g_backend->isTelegramRunning() || g_backend->isAutoTestRunning())) {
                hideToTray(true);
                return 0;
            }
            g_quitting = true;
            DestroyWindow(hwnd);
            return 0;
        case WM_DESTROY:
            KillTimer(hwnd, TIMER_POLL_STATS);
            KillTimer(hwnd, TIMER_UNLOAD_WEBVIEW);
            Shell_NotifyIconW(NIM_DELETE, &g_nid);
            if (g_trayIconHandle) { DestroyIcon(g_trayIconHandle); g_trayIconHandle = nullptr; }
            unloadWebViewToSaveRam();
            PostQuitMessage(0);
            return 0;
        default:
            break;
    }
    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInst, HINSTANCE, LPWSTR lpCmdLine, int) {
    /* AUDIT-04: жёсткий порядок поиска системных DLL (защита от DLL Search Order Hijacking в портативной папке) */
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    /* AUDIT-09: очищаем унаследованные из HKCU переменные WebView2 в elevated-процессе */
    for (const wchar_t *wvVar : {
            L"WEBVIEW2_ADDITIONAL_BROWSER_ARGUMENTS",
            L"WEBVIEW2_BROWSER_EXECUTABLE_FOLDER",
            L"WEBVIEW2_USER_DATA_FOLDER",
            L"WEBVIEW2_RELEASE_CHANNEL_PREFERENCE",
            L"WEBVIEW2_CHANNEL_SEARCH_KIND",
            L"WEBVIEW2_DEFAULT_BACKGROUND_COLOR" }) {
        SetEnvironmentVariableW(wvVar, nullptr);
    }

    /* Режим службы Windows (Session 0, без GUI/WebView2 и без окон UAC) */
    if (lpCmdLine && wcsstr(lpCmdLine, L"--service") != nullptr) {
        return BypassService::runDispatcher();
    }

    /* Защита от двойного запуска */
    HANDLE hMutex = CreateMutexW(nullptr, TRUE, L"Local\\BypassDPI_SingleInstance_Mutex");
    if (hMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        HWND existing = FindWindowW(kWndClass, nullptr);
        if (existing) PostMessageW(existing, WM_RESTORE_WINDOW, 0, 0);
        CloseHandle(hMutex);
        return 0;
    }

    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
    CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);

    g_hInst = hInst;
    const bool startMinimized = (lpCmdLine && wcsstr(lpCmdLine, L"--minimized") != nullptr);

    HICON hAppIconBig = static_cast<HICON>(LoadImageW(
        hInst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CYICON), LR_DEFAULTCOLOR | LR_SHARED));
    HICON hAppIconSm = static_cast<HICON>(LoadImageW(
        hInst, MAKEINTRESOURCEW(IDI_APP_ICON), IMAGE_ICON,
        GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CYSMICON), LR_DEFAULTCOLOR | LR_SHARED));

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInst;
    wc.hIcon = hAppIconBig ? hAppIconBig : LoadIconW(nullptr, IDI_APPLICATION);
    wc.hIconSm = hAppIconSm ? hAppIconSm : wc.hIcon;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = CreateSolidBrush(RGB(9, 11, 16));
    wc.lpszClassName = kWndClass;
    RegisterClassExW(&wc);

    const int W = 1100, H = 720;
    int sx = (GetSystemMetrics(SM_CXSCREEN) - W) / 2;
    int sy = (GetSystemMetrics(SM_CYSCREEN) - H) / 2;

    g_hwnd = CreateWindowExW(
        0, kWndClass, L"BypassDPI 3.2",
        WS_POPUP | WS_THICKFRAME | WS_MINIMIZEBOX | WS_MAXIMIZEBOX | WS_SYSMENU,
        sx, sy, W, H, nullptr, nullptr, hInst, nullptr);

    if (!g_hwnd) {
        if (hMutex) CloseHandle(hMutex);
        CoUninitialize();
        return 1;
    }
    if (hAppIconBig) SendMessageW(g_hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(hAppIconBig));
    if (hAppIconSm) SendMessageW(g_hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(hAppIconSm));

    /* Windows 11 скруглённые углы + тёмная рамка + мягкая тень */
    BOOL dark = TRUE;
    DwmSetWindowAttribute(g_hwnd, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &dark, sizeof(dark));
    DWORD corner = 2 /* DWMWCP_ROUND */;
    DwmSetWindowAttribute(g_hwnd, 33 /* DWMWA_WINDOW_CORNER_PREFERENCE */, &corner, sizeof(corner));
    MARGINS shadow = { 0, 0, 0, 1 };
    DwmExtendFrameIntoClientArea(g_hwnd, &shadow);

    g_backend = std::make_unique<AppBackend>([](std::string jsonMsg) {
        {
            std::lock_guard<std::mutex> lk(g_jsQueueMutex);
            if (g_jsQueue.size() >= 256) {
                /* Вытесняем самое старое шумное событие (stats/logs_batch), чтобы не терять финальные state-события */
                auto it = g_jsQueue.begin();
                for (auto cur = g_jsQueue.begin(); cur != g_jsQueue.end(); ++cur) {
                    if (cur->find("\"type\":\"stats\"") != std::string::npos ||
                        cur->find("\"type\":\"logs_batch\"") != std::string::npos) {
                        it = cur;
                        break;
                    }
                }
                g_jsQueue.erase(it);
            }
            g_jsQueue.push_back(std::move(jsonMsg));
        }
        if (g_hwnd && g_wvReady.load(std::memory_order_acquire)) PostMessageW(g_hwnd, WM_JS_FLUSH, 0, 0);
    });
    g_backend->setWindowHandle(g_hwnd);
    applyWindowTheme();

    /* Системный трей */
    g_trayIconHandle = loadStatusTrayIcon(false, false);
    g_nid.cbSize = sizeof(g_nid);
    g_nid.hWnd = g_hwnd;
    g_nid.uID = 1;
    g_nid.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
    g_nid.uCallbackMessage = WM_TRAY_CALLBACK;
    g_nid.hIcon = g_trayIconHandle;
    wcsncpy_s(g_nid.szTip, L"BypassDPI 3.2", _TRUNCATE);
    Shell_NotifyIconW(NIM_ADD, &g_nid);

    SetTimer(g_hwnd, TIMER_POLL_STATS, 450, nullptr);

    g_backend->autoStartTelegramIfSaved();

    if (startMinimized) {
        g_backend->startBypass();
        /* Даже не создаём WebView2 при автозапуске в трее — мгновенный старт и ~4-6 МБ RAM! */
    } else {
        ShowWindow(g_hwnd, SW_SHOW);
        UpdateWindow(g_hwnd);
        createWebView();
    }

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    /* Освобождаем single-instance mutex до teardown, чтобы повторный запуск не блокировался без окна */
    if (hMutex) {
        ReleaseMutex(hMutex);
        CloseHandle(hMutex);
        hMutex = nullptr;
    }
    g_backend.reset();
    CoUninitialize();
    return 0;
}
