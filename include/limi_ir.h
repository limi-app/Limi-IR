#ifndef LIMI_IR_H
#define LIMI_IR_H

#include <stdbool.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Status codes */
#define LIMI_IR_OK 0
#define LIMI_IR_ERR_NULL_PTR (-1)
#define LIMI_IR_ERR_INVALID_UTF8 (-2)
#define LIMI_IR_ERR_INVALID_JSON (-3)
#define LIMI_IR_ERR_INTERNAL (-4)
#define LIMI_IR_ERR_PANIC (-99)

/* Conflict policies */
#define LIMI_IR_CONFLICT_PER_SOURCE_EXACT 0u
#define LIMI_IR_CONFLICT_EXEMPTION_WINS 1u

/* Official IrSource bitmasks */
#define LIMI_IR_SOURCE_UTM (1u << 0)
#define LIMI_IR_SOURCE_UTM_ENHANCED (1u << 1)
#define LIMI_IR_SOURCE_FIREFOX (1u << 2)
#define LIMI_IR_SOURCE_BRAVE_CLEAN_URLS (1u << 3)
#define LIMI_IR_SOURCE_BRAVE_DEBOUNCE (1u << 4)
#define LIMI_IR_SOURCE_BRAVE_QUERY_FILTER (1u << 5)
#define LIMI_IR_SOURCE_CLEAR_URLS (1u << 6)
#define LIMI_IR_SOURCE_UNTRACKER (1u << 7)

typedef struct LimiIrEngineHandle LimiIrEngineHandle;

/**
 * Callback provided by host platform (Android Ktor/OkHttp or HarmonyOS NetworkKit / Cangjie HTTP)
 * to perform a single HTTP fetch for short-link expansion.
 *
 * Returns a heap-allocated NUL-terminated UTF-8 string, or NULL on error/no match.
 * Released immediately by limi-ir-ffi via LimiIrCallbackFree.
 */
typedef char *(*LimiIrFetchCallback)(const char *url, void *user_data);
typedef void (*LimiIrCallbackFree)(char *ptr, void *user_data);

/** Returns the Limi IR wire schema version (currently 1). */
uint32_t limi_ir_version(void);

/**
 * Returns the thread-local error message from the most recent failed call on this thread,
 * or NULL if no error occurred. Borrowed pointer; do not free.
 */
const char *limi_ir_last_error(void);

/** Frees any non-NULL UTF-8 string returned by limi_ir_* functions. */
void limi_ir_string_free(char *ptr);

/** Creates a thread-safe LimiIrEngine preloaded with built-in UTM rules. */
LimiIrEngineHandle *limi_ir_engine_new(void);

/** Destroys a LimiIrEngineHandle. Safe to pass NULL. */
void limi_ir_engine_free(LimiIrEngineHandle *handle);

/**
 * Incrementally compiles & links all upstream rule payloads encoded as IrSourceInputs JSON.
 * Returns LIMI_IR_OK (0) on success or a negative error code on failure.
 */
int32_t limi_ir_engine_update_sources(
    LimiIrEngineHandle *handle,
    const char *inputs_json
);

/**
 * Cleans `url` synchronously using local rules and returns JSON-encoded IrCleanResult.
 * `overrides_json` may be NULL or empty for default overrides.
 * Free the returned string with limi_ir_string_free(). Returns NULL on error.
 */
char *limi_ir_engine_clean_url_sync(
    const LimiIrEngineHandle *handle,
    const char *url,
    uint32_t active_mask,
    const char *overrides_json,
    uint32_t conflict_policy,
    bool collect_trace
);

/**
 * Cleans `url` using local rules plus optional platform HTTP callbacks for short-link expansion.
 * Free the returned string with limi_ir_string_free(). Returns NULL on error.
 */
char *limi_ir_engine_clean_url_with_network(
    const LimiIrEngineHandle *handle,
    const char *url,
    uint32_t active_mask,
    const char *overrides_json,
    uint32_t conflict_policy,
    bool collect_trace,
    LimiIrFetchCallback fetch_redirect_cb,
    LimiIrFetchCallback fetch_body_cb,
    LimiIrCallbackFree free_cb,
    void *user_data
);

/**
 * Lists native rule groups (JSON array of IrRuleGroupInfo) for `source_id`
 * (e.g. "clear_urls" or "untracker"). Free with limi_ir_string_free().
 */
char *limi_ir_engine_list_groups(
    const LimiIrEngineHandle *handle,
    const char *source_id
);

/**
 * Exports the canonical linked declarative IrBundle as JSON.
 * Free with limi_ir_string_free().
 */
char *limi_ir_engine_export_bundle(const LimiIrEngineHandle *handle);

#ifdef __cplusplus
}
#endif

#endif /* LIMI_IR_H */
