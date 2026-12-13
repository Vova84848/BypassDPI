#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif

#include "fast_bridge.h"

#include <string.h>

#ifndef LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR
#define LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR 0x00000100u
#endif
#ifndef LOAD_LIBRARY_SEARCH_SYSTEM32
#define LOAD_LIBRARY_SEARCH_SYSTEM32 0x00000800u
#endif

static INIT_ONCE g_fast_bridge_once = INIT_ONCE_STATIC_INIT;
static volatile LONG g_fast_bridge_loaded = 0;
static volatile LONG g_fast_bridge_enabled = 0;
static HMODULE g_fast_bridge_module = NULL;
fast_bridge_table_t g_fast_bridge = {0};

static int fast_bridge_env_disabled(void) {
    char env_buf[32];
    DWORD len = GetEnvironmentVariableA("FAST_ANYTHING_DISABLE", env_buf, (DWORD)sizeof(env_buf));
    if (len == 0) return 0;
    if (len >= sizeof(env_buf)) return 1;
    return (strcmp(env_buf, "0") != 0) ? 1 : 0;
}

static HMODULE fast_bridge_load_dll(void) {
#ifndef HAVE_FAST_ANYTHING
    /* Built with -DENABLE_FAST_ANYTHING=OFF: never load a stale bypassdpi_fast.dll from disk. */
    return NULL;
#else
    static const wchar_t kDllName[] = L"bypassdpi_fast.dll";
    const size_t dll_len = sizeof(kDllName) / sizeof(kDllName[0]);
    const DWORD kMaxPathCap = 32768u;

    DWORD cap = MAX_PATH;
    wchar_t *path = NULL;
    DWORD len = 0;

    for (;;) {
        wchar_t *buf = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (size_t)cap * sizeof(wchar_t));
        if (buf == NULL) {
            return NULL;
        }
        len = GetModuleFileNameW(NULL, buf, cap);
        if (len == 0) {
            HeapFree(GetProcessHeap(), 0, buf);
            return NULL;
        }
        if (len < cap) {
            path = buf;
            break;
        }
        HeapFree(GetProcessHeap(), 0, buf);
        if (cap >= kMaxPathCap) {
            return NULL;
        }
        cap = (cap <= kMaxPathCap / 2u) ? (cap * 2u) : kMaxPathCap;
    }

    wchar_t *last_sep = NULL;
    for (DWORD i = 0; i < len; ++i) {
        if (path[i] == L'\\' || path[i] == L'/') {
            last_sep = &path[i];
        }
    }

    HMODULE mod = NULL;
    if (last_sep != NULL) {
        size_t prefix_len = (size_t)(last_sep - path) + 1;
        size_t needed = prefix_len + dll_len;
        wchar_t *full_path = path;
        wchar_t *grown = NULL;

        if (needed > (size_t)cap) {
            if (needed <= (size_t)kMaxPathCap) {
                grown = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, needed * sizeof(wchar_t));
                if (grown != NULL) {
                    memcpy(grown, path, prefix_len * sizeof(wchar_t));
                    full_path = grown;
                }
            }
        }

        if (full_path != NULL && (grown != NULL || needed <= (size_t)cap)) {
            memcpy(full_path + prefix_len, kDllName, sizeof(kDllName));
            /* Never fall back to unqualified LoadLibraryW (CWD / PATH search hijacking). */
            mod = LoadLibraryExW(full_path, NULL,
                                 LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        }

        if (grown != NULL) {
            HeapFree(GetProcessHeap(), 0, grown);
        }
    }

    HeapFree(GetProcessHeap(), 0, path);
    return mod;
#endif
}

static BOOL CALLBACK fast_bridge_init_callback(PINIT_ONCE init_once, PVOID param, PVOID *ctx) {
    (void)init_once;
    (void)param;
    (void)ctx;

    HMODULE mod = fast_bridge_load_dll();
    if (mod == NULL) {
        InterlockedExchange(&g_fast_bridge_loaded, 0);
        InterlockedExchange(&g_fast_bridge_enabled, 0);
        return TRUE;
    }

    fast_bridge_table_t tbl;
    memset(&tbl, 0, sizeof(tbl));

    tbl.abi_version              = (fa_abi_version_fn)GetProcAddress(mod, "fa_abi_version");
    tbl.hostlist_set_entries     = (fa_hostlist_set_entries_fn)GetProcAddress(mod, "fa_hostlist_set_entries");
    tbl.hostlist_contains        = (fa_hostlist_contains_fn)GetProcAddress(mod, "fa_hostlist_contains");
    tbl.hostlist_contains_len    = (fa_hostlist_contains_len_fn)GetProcAddress(mod, "fa_hostlist_contains_len");
    tbl.ip_ranges_set_raw        = (fa_ip_ranges_set_raw_fn)GetProcAddress(mod, "fa_ip_ranges_set_raw");
    tbl.ip_range_contains        = (fa_ip_range_contains_fn)GetProcAddress(mod, "fa_ip_range_contains");
    tbl.hop_cache_clear          = (fa_hop_cache_clear_fn)GetProcAddress(mod, "fa_hop_cache_clear");
    tbl.hop_cache_record         = (fa_hop_cache_record_fn)GetProcAddress(mod, "fa_hop_cache_record");
    tbl.hop_cache_lookup         = (fa_hop_cache_lookup_fn)GetProcAddress(mod, "fa_hop_cache_lookup");
    tbl.find_sni                 = (fa_find_sni_fn)GetProcAddress(mod, "fa_find_sni");
    tbl.inspect_tls_client_hello = (fa_inspect_tls_client_hello_fn)GetProcAddress(mod, "fa_inspect_tls_client_hello");
    tbl.compute_multisplit_cuts  = (fa_compute_multisplit_cuts_fn)GetProcAddress(mod, "fa_compute_multisplit_cuts");
    tbl.tg_proxy_start           = (fa_tg_proxy_start_fn)GetProcAddress(mod, "fa_tg_proxy_start");
    tbl.tg_proxy_stop            = (fa_tg_proxy_stop_fn)GetProcAddress(mod, "fa_tg_proxy_stop");
    tbl.tg_proxy_is_running      = (fa_tg_proxy_is_running_fn)GetProcAddress(mod, "fa_tg_proxy_is_running");
    tbl.tg_proxy_get_stats       = (fa_tg_proxy_get_stats_fn)GetProcAddress(mod, "fa_tg_proxy_get_stats");
    tbl.tg_proxy_test_dcs        = (fa_tg_proxy_test_dcs_fn)GetProcAddress(mod, "fa_tg_proxy_test_dcs");

    int all_ok = (tbl.abi_version != NULL &&
                  tbl.abi_version() == FA_ABI_VERSION &&
                  tbl.hostlist_set_entries != NULL &&
                  tbl.hostlist_contains != NULL &&
                  tbl.hostlist_contains_len != NULL &&
                  tbl.ip_ranges_set_raw != NULL &&
                  tbl.ip_range_contains != NULL &&
                  tbl.hop_cache_clear != NULL &&
                  tbl.hop_cache_record != NULL &&
                  tbl.hop_cache_lookup != NULL &&
                  tbl.find_sni != NULL &&
                  tbl.inspect_tls_client_hello != NULL &&
                  tbl.compute_multisplit_cuts != NULL);

    if (!all_ok) {
        FreeLibrary(mod);
        InterlockedExchange(&g_fast_bridge_loaded, 0);
        InterlockedExchange(&g_fast_bridge_enabled, 0);
        return TRUE;
    }

    g_fast_bridge = tbl;
    g_fast_bridge_module = mod;
    InterlockedExchange(&g_fast_bridge_loaded, 1);
    InterlockedExchange(&g_fast_bridge_enabled, fast_bridge_env_disabled() ? 0 : 1);
    return TRUE;
}

void fast_bridge_ensure_init(void) {
    InitOnceExecuteOnce(&g_fast_bridge_once, fast_bridge_init_callback, NULL, NULL);
}

int fast_bridge_is_loaded(void) {
    fast_bridge_ensure_init();
    return InterlockedCompareExchange(&g_fast_bridge_loaded, 0, 0) != 0;
}

int fast_bridge_is_active(void) {
    fast_bridge_ensure_init();
    return InterlockedCompareExchange(&g_fast_bridge_loaded, 0, 0) != 0 &&
           InterlockedCompareExchange(&g_fast_bridge_enabled, 0, 0) != 0;
}

void fast_bridge_set_enabled(int enabled) {
    fast_bridge_ensure_init();
    if (InterlockedCompareExchange(&g_fast_bridge_loaded, 0, 0) != 0) {
        InterlockedExchange(&g_fast_bridge_enabled, enabled ? 1 : 0);
    } else {
        InterlockedExchange(&g_fast_bridge_enabled, 0);
    }
}

void fast_bridge_reload_from_env(void) {
    fast_bridge_ensure_init();
    if (InterlockedCompareExchange(&g_fast_bridge_loaded, 0, 0) != 0) {
        InterlockedExchange(&g_fast_bridge_enabled, fast_bridge_env_disabled() ? 0 : 1);
    }
}
