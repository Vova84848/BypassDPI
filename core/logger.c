#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include "logger.h"
#include <stdio.h>
#include <stdarg.h>
#include <windows.h>

static log_callback_t g_callback = NULL;
static SRWLOCK g_callback_lock = SRWLOCK_INIT;
static volatile LONG g_stdout_enabled = 1;

void logger_set_callback(log_callback_t callback) {
    AcquireSRWLockExclusive(&g_callback_lock);
    g_callback = callback;
    ReleaseSRWLockExclusive(&g_callback_lock);
}

void logger_set_stdout_enabled(int enabled) {
    InterlockedExchange(&g_stdout_enabled, enabled ? 1 : 0);
}

static int logger_has_stdout(void) {
    static volatile LONG cached = -1;
    LONG val = InterlockedCompareExchange(&cached, 0, 0);
    if (val == -1) {
        HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
        val = (h != NULL && h != INVALID_HANDLE_VALUE && GetFileType(h) != FILE_TYPE_UNKNOWN) ? 1 : 0;
        InterlockedCompareExchange(&cached, val, -1);
    }
    return val != 0;
}

void logger_log(log_level_t level, const char *fmt, ...) {
    int has_stdout = (InterlockedCompareExchange(&g_stdout_enabled, 0, 0) != 0) && logger_has_stdout();

    AcquireSRWLockShared(&g_callback_lock);
    int has_cb = (g_callback != NULL);
    ReleaseSRWLockShared(&g_callback_lock);

    if (!has_stdout && !has_cb) {
        return;
    }

    char buffer[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    if (has_stdout) {
        printf("[%d] %s\n", level, buffer);
    }

    /* AUDIT-15: держим shared-лок на всём вызове callback, чтобы logger_set_callback(NULL)
     * (exclusive-лок) гарантированно дождался завершения всех in-flight колбэков. */
    AcquireSRWLockShared(&g_callback_lock);
    if (g_callback) {
        g_callback(level, buffer);
    }
    ReleaseSRWLockShared(&g_callback_lock);
}
