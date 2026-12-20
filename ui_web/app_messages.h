#ifndef APP_MESSAGES_H
#define APP_MESSAGES_H

#include <windows.h>

inline constexpr UINT WM_JS_FLUSH       = WM_APP + 1;
inline constexpr UINT WM_TRAY_UPDATE    = WM_APP + 2;
inline constexpr UINT WM_HIDE_TO_TRAY   = WM_APP + 3;
inline constexpr UINT WM_TRAY_CALLBACK  = WM_APP + 4;
inline constexpr UINT WM_START_DRAG     = WM_APP + 5;
inline constexpr UINT WM_THEME_UPDATE   = WM_APP + 6;
inline constexpr UINT WM_RESTORE_WINDOW = WM_APP + 10;
inline constexpr UINT WM_APP_QUIT       = WM_APP + 11;

#endif // APP_MESSAGES_H
