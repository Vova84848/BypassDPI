#ifndef SERVICE_WIN32_H
#define SERVICE_WIN32_H

#include <string>
#include <windows.h>

namespace BypassService {

constexpr wchar_t kServiceName[]        = L"BypassDPIService";
constexpr wchar_t kServiceDisplayName[] = L"BypassDPI Core Service";
constexpr wchar_t kServiceDescription[] = L"BypassDPI background DPI evasion core & Telegram WS proxy (starts before user logon without UAC prompts).";

/* Каталог данных службы (%ProgramData%\BypassDPI), доступный процессу LocalSystem */
std::wstring serviceDataDirW();

/* Синхронизирует config.json и lists/ из пользовательского каталога в %ProgramData%\BypassDPI */
bool syncConfigFromUserDir(const std::wstring &userDataDir);

/* Запрос текущего состояния службы через Win32 SCM */
void queryStatus(bool &installed, bool &running);

/* Возвращает каталог установленного бинарника службы (например %ProgramData%\BypassDPI\service_bin), если служба установлена */
std::wstring queryInstalledBinDirW();

/* Установка (или обновление бинарного пути) + запуск службы */
bool installAndStart(const std::wstring &userDataDir, std::string &errOut);
bool startService(std::string &errOut);
bool stopService(std::string &errOut);
bool uninstallService(std::string &errOut);

/* Точка входа при запуске BypassDPI.exe --service (Session 0, без GUI/WebView2) */
int runDispatcher();

} // namespace BypassService

#endif // SERVICE_WIN32_H
