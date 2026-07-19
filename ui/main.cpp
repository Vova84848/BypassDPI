#include <QApplication>
#include "mainwindow.h"
#ifdef _WIN32
#include <windows.h>
#endif
int main(int argc, char *argv[]) {
#ifdef _WIN32
    // Объявляем приложение per-monitor DPI aware ДО создания QApplication —
    // без этого Windows растягивает готовое окно как битмап и всё выглядит "заблюренным"
    SetProcessDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2);
#endif
    QApplication app(argc, argv);
    Q_INIT_RESOURCE(icons);
    MainWindow window;
    window.show();
    return app.exec();
}
