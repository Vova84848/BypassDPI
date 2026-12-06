#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include "logger.h"
#include <stdio.h>
#include <stdarg.h>
#include <windows.h>

static log_callback_t g_callback = NULL;
static SRWLOCK g_callback_lock = SRWLOCK_INIT;

void logger_set_callback(log_callback_t callback) {
    AcquireSRWLockExclusive(&g_callback_lock);
    g_callback = callback;
    ReleaseSRWLockExclusive(&g_callback_lock);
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
    int has_stdout = logger_has_stdout();

    // Берём колбэк под локом и вызываем уже локальную копию указателя —
    // закрывает гонку между logger_set_callback() (UI-поток, при
    // создании/уничтожении EngineWorker) и logger_log() (поток движка,
    // на каждое событие).
    AcquireSRWLockShared(&g_callback_lock);
    log_callback_t callback = g_callback;
    ReleaseSRWLockShared(&g_callback_lock);

    if (!has_stdout && !callback) {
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

    if (callback) {
        callback(level, buffer);
    }
}
