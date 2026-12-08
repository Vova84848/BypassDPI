#include <QApplication>
#include "mainwindow.h"
#ifdef _WIN32
#include <windows.h>
#endif

int main(int argc, char *argv[]) {
#ifdef _WIN32
    // Ограничиваем поиск DLL каталогом приложения и System32 (защита от DLL Search Order Hijacking в процессе requireAdministrator)
    {
        typedef BOOL (WINAPI *SetDefaultDllDirectoriesFn)(DWORD);
        HMODULE kernel32 = GetModuleHandleW(L"kernel32.dll");
        if (kernel32) {
            auto setDllDirs = reinterpret_cast<SetDefaultDllDirectoriesFn>(
                reinterpret_cast<void*>(GetProcAddress(kernel32, "SetDefaultDllDirectories")));
            if (setDllDirs) {
                // LOAD_LIBRARY_SEARCH_APPLICATION_DIR (0x200) | LOAD_LIBRARY_SEARCH_SYSTEM32 (0x800)
                setDllDirs(0x00000200u | 0x00000800u);
            }
        }
    }

    // Объявляем приложение per-monitor DPI aware ДО создания QApplication —
    // без этого Windows растягивает готовое окно как битмап и всё выглядит "заблюренным"
    typedef BOOL (WINAPI *SetProcessDpiAwarenessContextFn)(HANDLE);
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32) {
        auto fn = reinterpret_cast<SetProcessDpiAwarenessContextFn>(
            reinterpret_cast<void*>(GetProcAddress(user32, "SetProcessDpiAwarenessContext")));
        if (fn) {
            // DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2 == (HANDLE)-4
            fn(reinterpret_cast<HANDLE>(static_cast<intptr_t>(-4)));
        } else {
            SetProcessDPIAware();
        }
    }
#endif
    QApplication app(argc, argv);
    app.setQuitOnLastWindowClosed(false);
    Q_INIT_RESOURCE(icons);
    MainWindow window;
    if (app.arguments().contains("--minimized")) {
        window.startMinimizedToTray();
    } else {
        window.show();
    }
    return app.exec();
}
