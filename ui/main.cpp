#include <QApplication>
#include "mainwindow.h"
#ifdef _WIN32
#include <windows.h>
#endif

int main(int argc, char *argv[]) {
#ifdef _WIN32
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
    Q_INIT_RESOURCE(icons);
    MainWindow window;
    window.show();
    return app.exec();
}
