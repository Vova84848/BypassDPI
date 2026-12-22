#ifndef LOGGER_H
#define LOGGER_H

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    LOG_DEBUG = 0,
    LOG_INFO,
    LOG_SUCCESS,
    LOG_WARNING,
    LOG_ERROR
} log_level_t;

typedef void (*log_callback_t)(log_level_t level, const char *message);

void logger_set_callback(log_callback_t callback);
void logger_set_stdout_enabled(int enabled);
void logger_log(log_level_t level, const char *fmt, ...);

#define LOG_D(...) logger_log(LOG_DEBUG,   __VA_ARGS__)
#define LOG_I(...) logger_log(LOG_INFO,    __VA_ARGS__)
#define LOG_S(...) logger_log(LOG_SUCCESS, __VA_ARGS__)
#define LOG_W(...) logger_log(LOG_WARNING, __VA_ARGS__)
#define LOG_E(...) logger_log(LOG_ERROR,   __VA_ARGS__)

#ifdef __cplusplus
}
#endif

#endif // LOGGER_H
