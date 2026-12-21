#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#include "lua_engine.h"
#include "logger.h"
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#include "lua.h"
#include "lauxlib.h"
#include "lualib.h"

#define LUA_SANDBOX_MEM_LIMIT (4u * 1024u * 1024u) /* 4 MB hard RAM cap per VM */

typedef struct {
    size_t used;
    size_t limit;
    int    timed_out;
} lua_mem_budget_t;

static lua_mem_budget_t *lua_state_budget(lua_State *L) {
    void *ud = NULL;
    (void)lua_getallocf(L, &ud);
    return (lua_mem_budget_t *)ud;
}

static SRWLOCK g_lua_lock = SRWLOCK_INIT;
static lua_State *g_L = NULL;
static lua_mem_budget_t *g_lua_budget = NULL;
static char g_lua_script_name[260] = {0};
static int g_lua_has_tls_hook = 0;
static int g_lua_has_udp_hook = 0;
static volatile LONG g_lua_suspended = 0;

/* Безопасный аллокатор с жёстким лимитом RAM (защита от OOM через string.rep и др.) */
static void *lua_capped_alloc(void *ud, void *ptr, size_t osize, size_t nsize) {
    lua_mem_budget_t *b = (lua_mem_budget_t *)ud;
    if (nsize == 0) {
        if (ptr != NULL && b != NULL) {
            b->used = (b->used >= osize) ? (b->used - osize) : 0;
        }
        free(ptr);
        return NULL;
    }

    size_t old_bytes = (ptr != NULL) ? osize : 0;
    if (b != NULL) {
        if (nsize > old_bytes && (nsize - old_bytes) > (b->limit - b->used)) {
            return NULL; /* Lua корректно вернёт "not enough memory" внутри lua_pcall */
        }
    }

    void *nptr = realloc(ptr, nsize);
    if (nptr != NULL && b != NULL) {
        if (nsize >= old_bytes) b->used += (nsize - old_bytes);
        else b->used = (b->used >= (old_bytes - nsize)) ? (b->used - (old_bytes - nsize)) : 0;
    }
    return nptr;
}

/* Предохранитель от бесконечного цикла в пользовательских Lua-скриптах.
 * Помечает VM флагом timed_out и переводит hook на шаг 1, чтобы pcall/xpcall
 * не могли проглотить ошибку таймаута и продолжить бесконечный цикл. */
static void lua_timeout_hook(lua_State *L, lua_Debug *ar) {
    (void)ar;
    lua_mem_budget_t *b = lua_state_budget(L);
    if (b != NULL) {
        b->timed_out = 1;
    }
    lua_sethook(L, lua_timeout_hook, LUA_MASKCOUNT | LUA_MASKCALL | LUA_MASKRET, 1);
    luaL_error(L, "Lua script instruction limit exceeded (possible infinite loop)");
}

/* Безопасная замена pcall: обычные ошибки перехватываются штатно,
 * но сработавший таймаут песочницы (timed_out) пробрасывается вверх неперехватываемо. */
static int l_safe_pcall(lua_State *L) {
    lua_mem_budget_t *b = lua_state_budget(L);
    if (b != NULL && b->timed_out) {
        return luaL_error(L, "Lua script instruction limit exceeded (possible infinite loop)");
    }
    luaL_checkany(L, 1);
    int nargs = lua_gettop(L) - 1;
    int rc = lua_pcall(L, nargs, LUA_MULTRET, 0);
    if (b != NULL && b->timed_out) {
        return luaL_error(L, "Lua script instruction limit exceeded (possible infinite loop)");
    }
    lua_pushboolean(L, rc == LUA_OK);
    lua_insert(L, 1);
    return lua_gettop(L);
}

/* Безопасная замена xpcall: НЕ передаёт пользовательский msgh в errfunc (где L->allowhook==0
 * после lua_timeout_hook!), а запускает msgh только после возврата lua_pcall (когда allowhook==1)
 * и никогда не запускает msgh при сработавшем таймауте песочницы. */
static int l_safe_xpcall(lua_State *L) {
    lua_mem_budget_t *b = lua_state_budget(L);
    if (b != NULL && b->timed_out) {
        return luaL_error(L, "Lua script instruction limit exceeded (possible infinite loop)");
    }
    int n = lua_gettop(L);
    luaL_checkany(L, 1);
    luaL_checktype(L, 2, LUA_TFUNCTION);

    /* Сохраняем msgh на позиции 1, перемещаем f и args выше него */
    lua_pushvalue(L, 2); /* msgh */
    lua_remove(L, 2);    /* stack: f, args..., msgh */
    lua_insert(L, 1);    /* stack: msgh, f, args... */

    int rc = lua_pcall(L, n - 2, LUA_MULTRET, 0);
    if (b != NULL && b->timed_out) {
        return luaL_error(L, "Lua script instruction limit exceeded (possible infinite loop)");
    }
    if (rc == LUA_OK) {
        lua_remove(L, 1); /* убрать msgh */
        lua_pushboolean(L, 1);
        lua_insert(L, 1);
        return lua_gettop(L);
    }

    /* Обычная ошибка (не таймаут): вызываем msgh(err) под активным hook (L->allowhook == 1) */
    /* stack сейчас: msgh (idx 1), err (idx 2) */
    int hrc = lua_pcall(L, 1, 1, 0);
    if (b != NULL && b->timed_out) {
        return luaL_error(L, "Lua script instruction limit exceeded (possible infinite loop)");
    }
    if (hrc != LUA_OK) {
        lua_pop(L, 1);
        lua_pushliteral(L, "error in error handling");
    }
    lua_pushboolean(L, 0);
    lua_insert(L, 1);
    return 2;
}

/* Безопасное чтение глобальной переменной БЕЗ вызова __index метаметодов */
static int rawget_global(lua_State *L, const char *name) {
    lua_pushglobaltable(L);
    lua_pushstring(L, name);
    int t = lua_rawget(L, -2);
    lua_remove(L, -2); /* убрать _G, оставить значение на вершине */
    return t;
}

/* Безопасное чтение поля таблицы БЕЗ вызова __index метаметодов */
static int rawget_field(lua_State *L, int table_idx, const char *key) {
    int abs_idx = lua_absindex(L, table_idx);
    lua_pushstring(L, key);
    return lua_rawget(L, abs_idx);
}

/* Проверка hostname (RFC): только a-zA-Z0-9.-, длина 1..63, без пробелов и спецсимволов */
static int is_valid_rfc_hostname(const char *s) {
    if (!s) return 0;
    size_t len = strlen(s);
    if (len < 1 || len > 63) return 0;
    if (s[0] == '.' || s[0] == '-' || s[len - 1] == '.' || s[len - 1] == '-') return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        int ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                 (c >= '0' && c <= '9') || c == '.' || c == '-';
        if (!ok) return 0;
    }
    return 1;
}

/* Защита от катастрофического бэктрекинга в C-функциях string.find/match/gmatch/gsub.
 * Учитываются все квантификаторы Lua ('*', '+', '-', '?'), т.к. C-код lstrlib.c не тикает Lua hook. */
static int l_safe_pattern_wrapper(lua_State *L) {
    lua_mem_budget_t *b = lua_state_budget(L);
    if (b != NULL && b->timed_out) {
        return luaL_error(L, "Lua script instruction limit exceeded (possible infinite loop)");
    }

    size_t subj_len = 0, pat_len = 0;
    const char *subj = luaL_checklstring(L, 1, &subj_len);
    const char *pat  = luaL_checklstring(L, 2, &pat_len);
    (void)subj;

    if (subj_len > 4096) {
        return luaL_error(L, "string pattern subject exceeds 4096-byte sandbox limit");
    }

    int is_find = lua_toboolean(L, lua_upvalueindex(2));
    int is_plain = (is_find && lua_gettop(L) >= 4 && lua_toboolean(L, 4));

    if (is_plain) {
        if (pat_len > 256) {
            return luaL_error(L, "plain search needle exceeds 256-byte sandbox limit");
        }
    } else {
        if (pat_len > 64) {
            return luaL_error(L, "string pattern exceeds 64-byte sandbox limit");
        }

        /* Строгий потолок числа квантификаторов: на короткой строке <=512B допускаем до 2
         * (O(N^2) <= 131K шагов), на более длинной <=4096B — не более 1 (O(N)),
         * исключая экспоненциальный ('a?a?a?...') и кубический ('.*.*.*b') ReDoS. */
        const int max_quant = (subj_len <= 512u) ? 2 : 1;
        int quantifiers = 0;
        int in_class = 0;
        for (size_t i = 0; i < pat_len; i++) {
            unsigned char ch = (unsigned char)pat[i];
            if (ch == '%') {
                i++; /* пропустить экранированный символ */
                continue;
            }
            if (!in_class && ch == '[') {
                in_class = 1;
                if (i + 1 < pat_len && pat[i + 1] == '^') i++;
                if (i + 1 < pat_len && pat[i + 1] == ']') i++; /* буквальная ']' в начале класса */
                continue;
            }
            if (in_class) {
                if (ch == ']') in_class = 0;
                continue;
            }
            if (ch == '*' || ch == '+' || ch == '-' || ch == '?') {
                quantifiers++;
                if (quantifiers > max_quant) {
                    return luaL_error(L, "string pattern has too many quantifiers (ReDoS sandbox limit)");
                }
            }
        }
    }

    int nargs = lua_gettop(L);
    lua_pushvalue(L, lua_upvalueindex(1));
    lua_insert(L, 1);
    lua_call(L, nargs, LUA_MULTRET);
    if (b != NULL && b->timed_out) {
        return luaL_error(L, "Lua script instruction limit exceeded (possible infinite loop)");
    }
    return lua_gettop(L);
}

static void wrap_string_pattern_fn(lua_State *L, int str_tbl_idx, const char *fn_name, int is_find) {
    int abs_idx = lua_absindex(L, str_tbl_idx);
    lua_pushstring(L, fn_name);
    if (lua_rawget(L, abs_idx) == LUA_TFUNCTION) {
        lua_pushboolean(L, is_find);
        lua_pushcclosure(L, l_safe_pattern_wrapper, 2);
        lua_pushstring(L, fn_name);
        lua_insert(L, -2);
        lua_rawset(L, abs_idx);
    } else {
        lua_pop(L, 1);
    }
}

static SRWLOCK g_lua_log_lock = SRWLOCK_INIT;

static int l_dpi_log(lua_State *L) {
    const char *msg = luaL_checkstring(L, 1);
    static ULONGLONG s_last_log_tick = 0;
    static int s_burst = 0;
    ULONGLONG now = GetTickCount64();
    int allow = 0;
    AcquireSRWLockExclusive(&g_lua_log_lock);
    if (now - s_last_log_tick >= 1000ULL) {
        s_last_log_tick = now;
        s_burst = 0;
    }
    if (s_burst < 20) {
        s_burst++;
        allow = 1;
    }
    ReleaseSRWLockExclusive(&g_lua_log_lock);
    if (allow) {
        LOG_I("[Lua] %.256s", msg);
    }
    return 0;
}

static int l_dpi_match_domain(lua_State *L) {
    const char *sni = luaL_optstring(L, 1, "");
    const char *dom = luaL_optstring(L, 2, "");
    size_t slen = strlen(sni);
    size_t dlen = strlen(dom);
    int matched = 0;
    if (dlen > 0) {
        if (slen == dlen) {
            matched = (_stricmp(sni, dom) == 0);
        } else if (slen > dlen && sni[slen - dlen - 1] == '.') {
            matched = (_stricmp(sni + (slen - dlen), dom) == 0);
        }
    }
    lua_pushboolean(L, matched);
    return 1;
}

static int l_dpi_pass(lua_State *L) {
    lua_newtable(L);
    lua_pushstring(L, "pass");
    lua_setfield(L, -2, "action");
    return 1;
}

static int l_dpi_drop(lua_State *L) {
    lua_newtable(L);
    lua_pushstring(L, "drop");
    lua_setfield(L, -2, "action");
    return 1;
}

/* dpi.run("hostfakesplit", { ttl=6, repeats=3, fake_host="ya.ru", fooling="badseq,badts", tls_mod="rnd,dupsid,rndsni", seqovl=16, wssize=2, frags=16, split_pos=0, autottl=2 }) */
static int l_dpi_run(lua_State *L) {
    const char *method = luaL_checkstring(L, 1);
    lua_newtable(L);
    lua_pushstring(L, "strategy");
    lua_setfield(L, -2, "action");
    lua_pushstring(L, method);
    lua_setfield(L, -2, "method");
    if (lua_istable(L, 2)) {
        lua_pushvalue(L, 2);
        lua_setfield(L, -2, "opts");
    }
    return 1;
}

/* dpi.udp_fake(repeats, ttl, pad_len) OR dpi.udp_fake({ repeats=4, ttl=6, pad=10 }) */
static int l_dpi_udp_fake(lua_State *L) {
    lua_Integer reps = 4;
    lua_Integer ttl  = 0;
    lua_Integer pad  = 0;
    if (lua_istable(L, 1)) {
        lua_getfield(L, 1, "repeats"); if (lua_isinteger(L, -1)) reps = lua_tointeger(L, -1); lua_pop(L, 1);
        lua_getfield(L, 1, "ttl");     if (lua_isinteger(L, -1)) ttl  = lua_tointeger(L, -1); lua_pop(L, 1);
        lua_getfield(L, 1, "pad");     if (lua_isinteger(L, -1)) pad  = lua_tointeger(L, -1); lua_pop(L, 1);
    } else {
        reps = luaL_optinteger(L, 1, 4);
        ttl  = luaL_optinteger(L, 2, 0);
        pad  = luaL_optinteger(L, 3, 0);
    }
    lua_newtable(L);
    lua_pushstring(L, "udp_fake");
    lua_setfield(L, -2, "action");
    lua_pushinteger(L, reps);
    lua_setfield(L, -2, "repeats");
    lua_pushinteger(L, ttl);
    lua_setfield(L, -2, "ttl");
    lua_pushinteger(L, pad);
    lua_setfield(L, -2, "pad");
    return 1;
}

static const luaL_Reg kDpiLib[] = {
    { "log",          l_dpi_log },
    { "match_domain", l_dpi_match_domain },
    { "pass",         l_dpi_pass },
    { "drop",         l_dpi_drop },
    { "run",          l_dpi_run },
    { "udp_fake",     l_dpi_udp_fake },
    { NULL, NULL }
};

static lua_State *create_sandboxed_state(lua_mem_budget_t **out_budget) {
    lua_mem_budget_t *budget = (lua_mem_budget_t *)calloc(1, sizeof(lua_mem_budget_t));
    if (!budget) return NULL;
    budget->limit = LUA_SANDBOX_MEM_LIMIT;

    lua_State *L = lua_newstate(lua_capped_alloc, budget);
    if (!L) {
        free(budget);
        return NULL;
    }

    /* Загружаем только безопасные стандартные библиотеки (без os / io / package / debug) */
    luaL_requiref(L, "_G", luaopen_base, 1);
    lua_pop(L, 1);
    /* Не даём pcall/xpcall проглатывать таймаут песочницы или обходить allowhook в msgh */
    lua_pushcfunction(L, l_safe_pcall);  lua_setglobal(L, "pcall");
    lua_pushcfunction(L, l_safe_xpcall); lua_setglobal(L, "xpcall");

    luaL_requiref(L, LUA_STRLIBNAME, luaopen_string, 1);
    /* Убираем string.dump (генерация байткода) и защищаем pattern-функции от ReDoS */
    lua_pushnil(L);
    lua_setfield(L, -2, "dump");
    wrap_string_pattern_fn(L, -1, "find", 1);
    wrap_string_pattern_fn(L, -1, "match", 0);
    wrap_string_pattern_fn(L, -1, "gmatch", 0);
    wrap_string_pattern_fn(L, -1, "gsub", 0);
    lua_pop(L, 1);

    luaL_requiref(L, LUA_TABLIBNAME, luaopen_table, 1);
    lua_pop(L, 1);
    luaL_requiref(L, LUA_MATHLIBNAME, luaopen_math, 1);
    lua_pop(L, 1);
    luaL_requiref(L, LUA_UTF8LIBNAME, luaopen_utf8, 1);
    lua_pop(L, 1);

    /* Убираем опасные функции загрузки/байткода/GC из _G */
    lua_pushnil(L); lua_setglobal(L, "dofile");
    lua_pushnil(L); lua_setglobal(L, "loadfile");
    lua_pushnil(L); lua_setglobal(L, "load");
    lua_pushnil(L); lua_setglobal(L, "collectgarbage");

    /* Регистрируем глобальный модуль dpi */
    luaL_newlib(L, kDpiLib);
    lua_setglobal(L, "dpi");

    *out_budget = budget;
    return L;
}

static desync_method_t parse_lua_method(const char *m, desync_method_t fallback) {
    if (!m || !m[0]) return fallback;
    if (_stricmp(m, "none") == 0) return DESYNC_NONE;
    if (_stricmp(m, "split") == 0) return DESYNC_SPLIT;
    if (_stricmp(m, "disorder") == 0) return DESYNC_DISORDER;
    if (_stricmp(m, "multisplit") == 0) return DESYNC_MULTISPLIT;
    if (_stricmp(m, "multidisorder") == 0) return DESYNC_MULTIDISORDER;
    if (_stricmp(m, "fake") == 0) return DESYNC_FAKE;
    if (_stricmp(m, "fake_split") == 0 || _stricmp(m, "fake,split") == 0) return DESYNC_FAKE_SPLIT;
    if (_stricmp(m, "fake_disorder") == 0 || _stricmp(m, "fake,disorder") == 0) return DESYNC_FAKE_DISORDER;
    if (_stricmp(m, "fake_multisplit") == 0 || _stricmp(m, "fake,multisplit") == 0) return DESYNC_FAKE_MULTISPLIT;
    if (_stricmp(m, "fake_multidisorder") == 0 || _stricmp(m, "fake,multidisorder") == 0) return DESYNC_FAKE_MULTIDISORDER;
    if (_stricmp(m, "hostfakesplit") == 0) return DESYNC_HOSTFAKESPLIT;
    if (_stricmp(m, "fakedsplit") == 0) return DESYNC_FAKEDSPLIT;
    if (_stricmp(m, "fakeddisorder") == 0) return DESYNC_FAKEDDISORDER;
    if (_stricmp(m, "syndata") == 0) return DESYNC_SYNDATA;
    return fallback;
}

static int str_has_token_ci(const char *csv, const char *needle) {
    if (!csv || !needle) return 0;
    size_t nlen = strlen(needle);
    const char *p = csv;
    while (*p) {
        while (*p == ',' || *p == ' ' || *p == '\t') p++;
        const char *start = p;
        while (*p && *p != ',' && *p != ' ' && *p != '\t') p++;
        size_t len = (size_t)(p - start);
        if (len == nlen && _strnicmp(start, needle, nlen) == 0) return 1;
    }
    return 0;
}

static fooling_flags_t parse_lua_fooling(const char *s) {
    unsigned f = 0;
    if (str_has_token_ci(s, "badseq")) f |= FOOL_BADSEQ;
    if (str_has_token_ci(s, "badsum")) f |= FOOL_BADSUM;
    if (str_has_token_ci(s, "datanoack")) f |= FOOL_DATANOACK;
    if (str_has_token_ci(s, "badts") || str_has_token_ci(s, "ts")) f |= FOOL_BADTS;
    if (str_has_token_ci(s, "md5sig") || str_has_token_ci(s, "tcp_md5") || str_has_token_ci(s, "md5")) f |= FOOL_MD5SIG;
    return (fooling_flags_t)f;
}

static uint8_t parse_lua_tls_mod(const char *s) {
    uint8_t m = 0;
    if (str_has_token_ci(s, "rnd")) m |= TLS_MOD_RND;
    if (str_has_token_ci(s, "dupsid")) m |= TLS_MOD_DUPSID;
    if (str_has_token_ci(s, "rndsni")) m |= TLS_MOD_RNDSNI;
    return m;
}

int lua_engine_load_string(const char *code, const char *chunk_name, char *err_buf, size_t err_buf_len) {
    if (err_buf && err_buf_len > 0) err_buf[0] = '\0';
    if (!code || code[0] == '\0') {
        lua_engine_unload();
        return 1;
    }

    lua_mem_budget_t *budget = NULL;
    lua_State *L = create_sandboxed_state(&budget);
    if (!L) {
        if (err_buf && err_buf_len > 0) _snprintf_s(err_buf, err_buf_len, _TRUNCATE, "Failed to allocate Lua 5.4 VM");
        return 0;
    }

    const char *cname = (chunk_name && chunk_name[0]) ? chunk_name : "script.lua";
    /* Строго текстовый режим "t": запрещаем загрузку скомпилированного байткода Lua */
    if (luaL_loadbufferx(L, code, strlen(code), cname, "t") != LUA_OK) {
        const char *err = lua_tostring(L, -1);
        if (err_buf && err_buf_len > 0) _snprintf_s(err_buf, err_buf_len, _TRUNCATE, "%s", err ? err : "Lua syntax error");
        lua_close(L);
        free(budget);
        return 0;
    }

    budget->timed_out = 0;
    lua_sethook(L, lua_timeout_hook, LUA_MASKCOUNT, 200000);
    int rc = lua_pcall(L, 0, 0, 0);
    lua_sethook(L, NULL, 0, 0);
    budget->timed_out = 0;
    if (rc != LUA_OK) {
        const char *err = lua_tostring(L, -1);
        if (err_buf && err_buf_len > 0) _snprintf_s(err_buf, err_buf_len, _TRUNCATE, "%s", err ? err : "Lua runtime error");
        lua_close(L);
        free(budget);
        return 0;
    }

    rawget_global(L, "on_tls_client_hello");
    int has_tls = lua_isfunction(L, -1);
    lua_pop(L, 1);
    if (!has_tls) {
        rawget_global(L, "on_tls");
        has_tls = lua_isfunction(L, -1);
        lua_pop(L, 1);
    }

    rawget_global(L, "on_udp_packet");
    int has_udp = lua_isfunction(L, -1);
    lua_pop(L, 1);
    if (!has_udp) {
        rawget_global(L, "on_udp");
        has_udp = lua_isfunction(L, -1);
        lua_pop(L, 1);
    }

    lua_State *old_L = NULL;
    lua_mem_budget_t *old_budget = NULL;
    AcquireSRWLockExclusive(&g_lua_lock);
    old_L = g_L;
    old_budget = g_lua_budget;
    g_L = L;
    g_lua_budget = budget;
    g_lua_has_tls_hook = has_tls;
    g_lua_has_udp_hook = has_udp;
    _snprintf_s(g_lua_script_name, sizeof(g_lua_script_name), _TRUNCATE, "%s", cname);
    ReleaseSRWLockExclusive(&g_lua_lock);

    if (old_L) lua_close(old_L);
    free(old_budget);
    LOG_S("Lua 5.4 script loaded: %s (tls_hook=%d, udp_hook=%d)", cname, has_tls, has_udp);
    return 1;
}

int lua_engine_load_file(const char *path, char *err_buf, size_t err_buf_len) {
    if (err_buf && err_buf_len > 0) err_buf[0] = '\0';
    if (!path || path[0] == '\0') {
        lua_engine_unload();
        return 1;
    }

    FILE *fp = NULL;
    {
        wchar_t wpath[1024];
        int wlen = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wpath, (int)(sizeof(wpath) / sizeof(wpath[0])));
        if (wlen <= 0) {
            wlen = MultiByteToWideChar(CP_ACP, 0, path, -1, wpath, (int)(sizeof(wpath) / sizeof(wpath[0])));
        }
        if (wlen > 0) {
            (void)_wfopen_s(&fp, wpath, L"rb");
        }
    }
    if (!fp) {
        if (err_buf && err_buf_len > 0) _snprintf_s(err_buf, err_buf_len, _TRUNCATE, "Cannot open file: %s", path);
        return 0;
    }
    fseek(fp, 0, SEEK_END);
    long fsize = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (fsize <= 0 || fsize > 1024 * 1024) {
        fclose(fp);
        if (err_buf && err_buf_len > 0) _snprintf_s(err_buf, err_buf_len, _TRUNCATE, "Invalid script size");
        return 0;
    }

    char *buf = (char *)malloc((size_t)fsize + 1);
    if (!buf) {
        fclose(fp);
        return 0;
    }
    size_t rd = fread(buf, 1, (size_t)fsize, fp);
    fclose(fp);
    buf[rd] = '\0';

    /* Strip UTF-8 BOM if present */
    const char *code = buf;
    if (rd >= 3 && (unsigned char)buf[0] == 0xEF && (unsigned char)buf[1] == 0xBB && (unsigned char)buf[2] == 0xBF) {
        code = buf + 3;
    }

    int ok = lua_engine_load_string(code, path, err_buf, err_buf_len);
    free(buf);
    return ok;
}

void lua_engine_unload(void) {
    lua_State *old_L = NULL;
    lua_mem_budget_t *old_budget = NULL;
    AcquireSRWLockExclusive(&g_lua_lock);
    old_L = g_L;
    old_budget = g_lua_budget;
    g_L = NULL;
    g_lua_budget = NULL;
    g_lua_has_tls_hook = 0;
    g_lua_has_udp_hook = 0;
    g_lua_script_name[0] = '\0';
    ReleaseSRWLockExclusive(&g_lua_lock);

    if (old_L) {
        lua_close(old_L);
        free(old_budget);
        LOG_I("Lua 5.4 script unloaded");
    }
}

int lua_engine_is_active(void) {
    AcquireSRWLockShared(&g_lua_lock);
    int active = (g_L != NULL);
    ReleaseSRWLockShared(&g_lua_lock);
    return active;
}

int lua_engine_has_tls_hook(void) {
    AcquireSRWLockShared(&g_lua_lock);
    int has = (g_L != NULL && g_lua_has_tls_hook != 0);
    ReleaseSRWLockShared(&g_lua_lock);
    return has;
}

int lua_engine_has_udp_hook(void) {
    AcquireSRWLockShared(&g_lua_lock);
    int has = (g_L != NULL && g_lua_has_udp_hook != 0);
    ReleaseSRWLockShared(&g_lua_lock);
    return has;
}

void lua_engine_set_suspended(int suspended) {
    InterlockedExchange(&g_lua_suspended, suspended ? 1 : 0);
}

static lua_action_t eval_tls_hook_on_state(lua_State *L, const char *sni, const char *dst_ip,
                                           uint16_t src_port, uint16_t dst_port,
                                           uint32_t payload_len, int is_ipv6,
                                           const strategy_t *base_strat,
                                           strategy_t *out_strat,
                                           char *err_buf, size_t err_buf_len) {
    lua_action_t act = LUA_ACT_FALLTHROUGH;
    *out_strat = *base_strat;
    if (err_buf && err_buf_len > 0) err_buf[0] = '\0';

    int top = lua_gettop(L);
    rawget_global(L, "on_tls_client_hello");
    if (!lua_isfunction(L, -1)) {
        lua_pop(L, 1);
        rawget_global(L, "on_tls");
    }
    if (lua_isfunction(L, -1)) {
        lua_newtable(L);
        lua_pushstring(L, "sni");        lua_pushstring(L, sni ? sni : "");           lua_rawset(L, -3);
        lua_pushstring(L, "host");       lua_pushstring(L, sni ? sni : "");           lua_rawset(L, -3);
        lua_pushstring(L, "dst_ip");     lua_pushstring(L, dst_ip ? dst_ip : "");     lua_rawset(L, -3);
        lua_pushstring(L, "src_port");   lua_pushinteger(L, src_port);                lua_rawset(L, -3);
        lua_pushstring(L, "dst_port");   lua_pushinteger(L, dst_port);                lua_rawset(L, -3);
        lua_pushstring(L, "payload_len");lua_pushinteger(L, (lua_Integer)payload_len);lua_rawset(L, -3);
        lua_pushstring(L, "is_ipv6");    lua_pushboolean(L, is_ipv6);                 lua_rawset(L, -3);

        lua_mem_budget_t *b = lua_state_budget(L);
        if (b != NULL) b->timed_out = 0;
        lua_sethook(L, lua_timeout_hook, LUA_MASKCOUNT, 50000);
        int pcall_rc = lua_pcall(L, 1, 1, 0);
        lua_sethook(L, NULL, 0, 0); /* немедленно снимаем hook ДО чтения таблицы */
        if (b != NULL) b->timed_out = 0;

        if (pcall_rc == LUA_OK) {
            if (lua_istable(L, -1)) {
                int res_idx = lua_gettop(L);
                rawget_field(L, res_idx, "action");
                const char *action = (lua_type(L, -1) == LUA_TSTRING) ? lua_tostring(L, -1) : NULL;
                if (action && strcmp(action, "pass") == 0) {
                    act = LUA_ACT_PASS;
                } else if (action && strcmp(action, "drop") == 0) {
                    act = LUA_ACT_DROP;
                } else if (action && strcmp(action, "strategy") == 0) {
                    act = LUA_ACT_STRATEGY;

                    rawget_field(L, res_idx, "method");
                    if (lua_type(L, -1) == LUA_TSTRING) {
                        out_strat->method = parse_lua_method(lua_tostring(L, -1), out_strat->method);
                    }
                    lua_pop(L, 1);

                    rawget_field(L, res_idx, "opts");
                    if (lua_istable(L, -1)) {
                        int opts_idx = lua_gettop(L);

                        rawget_field(L, opts_idx, "ttl");
                        if (lua_isinteger(L, -1)) {
                            lua_Integer v = lua_tointeger(L, -1);
                            if (v >= 0 && v <= 255) out_strat->fake_ttl = (uint8_t)v;
                        }
                        lua_pop(L, 1);

                        rawget_field(L, opts_idx, "autottl");
                        if (lua_isinteger(L, -1)) {
                            lua_Integer v = lua_tointeger(L, -1);
                            if (v >= 0 && v <= 30) {
                                out_strat->autottl_delta = (uint8_t)v;
                                if (v > 0 && (out_strat->autottl_min == 0 || out_strat->autottl_max < out_strat->autottl_min)) {
                                    out_strat->autottl_min = 3;
                                    out_strat->autottl_max = 20;
                                }
                            }
                        }
                        lua_pop(L, 1);

                        rawget_field(L, opts_idx, "repeats");
                        if (lua_isinteger(L, -1)) {
                            lua_Integer v = lua_tointeger(L, -1);
                            if (v >= 1 && v <= 20) out_strat->repeats = (uint8_t)v;
                        }
                        lua_pop(L, 1);

                        rawget_field(L, opts_idx, "frags");
                        if (lua_isinteger(L, -1)) {
                            lua_Integer v = lua_tointeger(L, -1);
                            if (v >= 2 && v <= 64) out_strat->fragment_count = (uint8_t)v;
                        }
                        lua_pop(L, 1);

                        rawget_field(L, opts_idx, "split_pos");
                        if (lua_isinteger(L, -1)) {
                            lua_Integer v = lua_tointeger(L, -1);
                            if (v >= 0 && v <= 4096) out_strat->split_pos = (uint32_t)v;
                        }
                        lua_pop(L, 1);

                        rawget_field(L, opts_idx, "seqovl");
                        if (lua_isinteger(L, -1)) {
                            lua_Integer v = lua_tointeger(L, -1);
                            if (v >= 0 && v <= 652) out_strat->seqovl = (uint16_t)v;
                        }
                        lua_pop(L, 1);

                        rawget_field(L, opts_idx, "wssize");
                        if (lua_isinteger(L, -1)) {
                            lua_Integer v = lua_tointeger(L, -1);
                            if (v >= 0 && v <= 65535) out_strat->wssize = (uint16_t)v;
                        }
                        lua_pop(L, 1);

                        rawget_field(L, opts_idx, "wssize_scale");
                        if (lua_isinteger(L, -1)) {
                            lua_Integer v = lua_tointeger(L, -1);
                            if (v >= 0 && v <= 14) out_strat->wssize_scale = (uint8_t)v;
                        }
                        lua_pop(L, 1);

                        rawget_field(L, opts_idx, "fooling");
                        if (lua_type(L, -1) == LUA_TSTRING) {
                            out_strat->fooling = parse_lua_fooling(lua_tostring(L, -1));
                        }
                        lua_pop(L, 1);

                        rawget_field(L, opts_idx, "tls_mod");
                        if (lua_type(L, -1) == LUA_TSTRING) {
                            out_strat->tls_mod = parse_lua_tls_mod(lua_tostring(L, -1));
                        }
                        lua_pop(L, 1);

                        rawget_field(L, opts_idx, "fake_host");
                        if (lua_type(L, -1) == LUA_TSTRING) {
                            const char *fh = lua_tostring(L, -1);
                            if (is_valid_rfc_hostname(fh)) {
                                _snprintf_s(out_strat->fake_host, sizeof(out_strat->fake_host), _TRUNCATE, "%s", fh);
                            }
                        }
                        lua_pop(L, 1);
                    }
                    lua_pop(L, 1); /* pop opts */
                }
                lua_pop(L, 1); /* pop action */
            }
        } else {
            const char *err = lua_tostring(L, -1);
            if (err_buf && err_buf_len > 0) {
                _snprintf_s(err_buf, err_buf_len, _TRUNCATE, "%s", err ? err : "Lua runtime error");
            } else {
                static ULONGLONG s_last_err_tick = 0;
                ULONGLONG now = GetTickCount64();
                if (now - s_last_err_tick >= 2000ULL) {
                    s_last_err_tick = now;
                    LOG_W("[Lua] on_tls_client_hello error: %s", err ? err : "unknown");
                }
            }
        }
    }
    lua_settop(L, top);
    return act;
}

lua_action_t lua_engine_on_tls(const char *sni, const char *dst_ip,
                               uint16_t src_port, uint16_t dst_port,
                               uint32_t payload_len, int is_ipv6,
                               const strategy_t *base_strat,
                               strategy_t *out_strat) {
    if (!base_strat || !out_strat) return LUA_ACT_FALLTHROUGH;
    if (InterlockedCompareExchange(&g_lua_suspended, 0, 0) != 0) return LUA_ACT_FALLTHROUGH;
    AcquireSRWLockExclusive(&g_lua_lock);
    if (!g_L || !g_lua_has_tls_hook) {
        ReleaseSRWLockExclusive(&g_lua_lock);
        return LUA_ACT_FALLTHROUGH;
    }

    lua_action_t act = eval_tls_hook_on_state(g_L, sni, dst_ip, src_port, dst_port,
                                              payload_len, is_ipv6, base_strat, out_strat, NULL, 0);
    ReleaseSRWLockExclusive(&g_lua_lock);
    return act;
}

int lua_engine_dry_run_tls(const char *code, const char *sni,
                           const strategy_t *base_strat,
                           strategy_t *out_strat, lua_action_t *out_action,
                           char *err_buf, size_t err_buf_len) {
    if (err_buf && err_buf_len > 0) err_buf[0] = '\0';
    if (out_action) *out_action = LUA_ACT_FALLTHROUGH;
    if (!code || !base_strat || !out_strat) {
        if (err_buf && err_buf_len > 0) _snprintf_s(err_buf, err_buf_len, _TRUNCATE, "Invalid dry-run arguments");
        return 0;
    }

    lua_mem_budget_t *budget = NULL;
    lua_State *L = create_sandboxed_state(&budget);
    if (!L) {
        if (err_buf && err_buf_len > 0) _snprintf_s(err_buf, err_buf_len, _TRUNCATE, "Failed to allocate Lua 5.4 VM");
        return 0;
    }

    if (luaL_loadbufferx(L, code, strlen(code), "dry_run.lua", "t") != LUA_OK) {
        const char *err = lua_tostring(L, -1);
        if (err_buf && err_buf_len > 0) _snprintf_s(err_buf, err_buf_len, _TRUNCATE, "%s", err ? err : "Lua syntax error");
        lua_close(L);
        free(budget);
        return 0;
    }

    budget->timed_out = 0;
    lua_sethook(L, lua_timeout_hook, LUA_MASKCOUNT, 200000);
    int rc = lua_pcall(L, 0, 0, 0);
    lua_sethook(L, NULL, 0, 0);
    budget->timed_out = 0;
    if (rc != LUA_OK) {
        const char *err = lua_tostring(L, -1);
        if (err_buf && err_buf_len > 0) _snprintf_s(err_buf, err_buf_len, _TRUNCATE, "%s", err ? err : "Lua init error");
        lua_close(L);
        free(budget);
        return 0;
    }

    char hook_err[256] = {0};
    lua_action_t act = eval_tls_hook_on_state(L, sni ? sni : "", "1.1.1.1", 50000, 443, 450, 0,
                                              base_strat, out_strat, hook_err, sizeof(hook_err));
    lua_close(L);
    free(budget);

    if (hook_err[0] != '\0') {
        if (err_buf && err_buf_len > 0) _snprintf_s(err_buf, err_buf_len, _TRUNCATE, "%s", hook_err);
        return 0;
    }
    if (out_action) *out_action = act;
    return 1;
}

lua_action_t lua_engine_on_udp(const char *dst_ip,
                               uint16_t src_port, uint16_t dst_port,
                               uint32_t payload_len, int is_ipv6,
                               int is_quic, int is_wg,
                               uint8_t *out_fake_repeats,
                               uint8_t *out_fake_ttl,
                               uint8_t *out_pad_len) {
    if (InterlockedCompareExchange(&g_lua_suspended, 0, 0) != 0) return LUA_ACT_FALLTHROUGH;
    AcquireSRWLockExclusive(&g_lua_lock);
    if (!g_L || !g_lua_has_udp_hook) {
        ReleaseSRWLockExclusive(&g_lua_lock);
        return LUA_ACT_FALLTHROUGH;
    }

    lua_State *L = g_L;
    lua_action_t act = LUA_ACT_FALLTHROUGH;
    if (out_fake_repeats) *out_fake_repeats = 0;
    if (out_fake_ttl) *out_fake_ttl = 0;
    if (out_pad_len) *out_pad_len = 0;

    int top = lua_gettop(L);
    rawget_global(L, "on_udp_packet");
    if (!lua_isfunction(L, -1)) {
        lua_pop(L, 1);
        rawget_global(L, "on_udp");
    }
    if (lua_isfunction(L, -1)) {
        lua_newtable(L);
        lua_pushstring(L, "dst_ip");      lua_pushstring(L, dst_ip ? dst_ip : "");      lua_rawset(L, -3);
        lua_pushstring(L, "src_port");    lua_pushinteger(L, src_port);                 lua_rawset(L, -3);
        lua_pushstring(L, "dst_port");    lua_pushinteger(L, dst_port);                 lua_rawset(L, -3);
        lua_pushstring(L, "payload_len"); lua_pushinteger(L, (lua_Integer)payload_len); lua_rawset(L, -3);
        lua_pushstring(L, "is_ipv6");     lua_pushboolean(L, is_ipv6);                  lua_rawset(L, -3);
        lua_pushstring(L, "is_quic");     lua_pushboolean(L, is_quic);                  lua_rawset(L, -3);
        lua_pushstring(L, "is_wg");       lua_pushboolean(L, is_wg);                    lua_rawset(L, -3);

        lua_mem_budget_t *b = lua_state_budget(L);
        if (b != NULL) b->timed_out = 0;
        lua_sethook(L, lua_timeout_hook, LUA_MASKCOUNT, 50000);
        int pcall_rc = lua_pcall(L, 1, 1, 0);
        lua_sethook(L, NULL, 0, 0);
        if (b != NULL) b->timed_out = 0;

        if (pcall_rc == LUA_OK) {
            if (lua_istable(L, -1)) {
                int res_idx = lua_gettop(L);
                rawget_field(L, res_idx, "action");
                const char *action = (lua_type(L, -1) == LUA_TSTRING) ? lua_tostring(L, -1) : NULL;
                if (action && strcmp(action, "pass") == 0) {
                    act = LUA_ACT_PASS;
                } else if (action && strcmp(action, "drop") == 0) {
                    act = LUA_ACT_DROP;
                } else if (action && strcmp(action, "udp_fake") == 0) {
                    act = LUA_ACT_UDP_FAKE;

                    rawget_field(L, res_idx, "repeats");
                    if (lua_isinteger(L, -1) && out_fake_repeats) {
                        lua_Integer v = lua_tointeger(L, -1);
                        if (v >= 0 && v <= 16) *out_fake_repeats = (uint8_t)v;
                    }
                    lua_pop(L, 1);

                    rawget_field(L, res_idx, "ttl");
                    if (lua_isinteger(L, -1) && out_fake_ttl) {
                        lua_Integer v = lua_tointeger(L, -1);
                        if (v >= 0 && v <= 255) *out_fake_ttl = (uint8_t)v;
                    }
                    lua_pop(L, 1);

                    rawget_field(L, res_idx, "pad");
                    if (lua_isinteger(L, -1) && out_pad_len) {
                        lua_Integer v = lua_tointeger(L, -1);
                        if (v >= 0 && v <= 64) *out_pad_len = (uint8_t)v;
                    }
                    lua_pop(L, 1);
                }
                lua_pop(L, 1); /* pop action */
            }
        } else {
            static ULONGLONG s_last_udp_err_tick = 0;
            ULONGLONG now = GetTickCount64();
            if (now - s_last_udp_err_tick >= 2000ULL) {
                s_last_udp_err_tick = now;
                const char *err = lua_tostring(L, -1);
                LOG_W("[Lua] on_udp_packet error: %s", err ? err : "unknown");
            }
        }
    }
    lua_settop(L, top);
    ReleaseSRWLockExclusive(&g_lua_lock);
    return act;
}
