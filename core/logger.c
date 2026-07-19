#include "logger.h"
#include <stdio.h>
#include <stdarg.h>

static log_callback_t g_callback = NULL;

void logger_set_callback(log_callback_t callback) {
    g_callback = callback;
}

void logger_log(log_level_t level, const char *fmt, ...) {
    char buffer[1024];
    va_list args;
    va_start(args, fmt);
    vsnprintf(buffer, sizeof(buffer), fmt, args);
    va_end(args);

    printf("[%d] %s\n", level, buffer);

    if (g_callback) {
        g_callback(level, buffer);
    }
}
