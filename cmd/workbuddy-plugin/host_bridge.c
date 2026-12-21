#include "host_bridge.h"

#include <string.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <pthread.h>
#endif

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);

#ifdef _WIN32
static SRWLOCK wb_host_mu = SRWLOCK_INIT;
#define WB_LOCK()   AcquireSRWLockExclusive(&wb_host_mu)
#define WB_UNLOCK() ReleaseSRWLockExclusive(&wb_host_mu)
#else
static pthread_mutex_t wb_host_mu = PTHREAD_MUTEX_INITIALIZER;
#define WB_LOCK()   pthread_mutex_lock(&wb_host_mu)
#define WB_UNLOCK() pthread_mutex_unlock(&wb_host_mu)
#endif

static cliproxy_host_api wb_host_copy;
static int wb_host_present = 0;

void wb_store_host_api(const cliproxy_host_api* host) {
    WB_LOCK();
    if (host != NULL) {
        wb_host_copy = *host;
        wb_host_present = 1;
    } else {
        memset(&wb_host_copy, 0, sizeof(wb_host_copy));
        wb_host_present = 0;
    }
    WB_UNLOCK();
}

void wb_clear_host_api(void) {
    WB_LOCK();
    memset(&wb_host_copy, 0, sizeof(wb_host_copy));
    wb_host_present = 0;
    WB_UNLOCK();
}

int wb_call_host_api(const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response, cliproxy_host_free_fn* out_free) {
    cliproxy_host_api snapshot;
    int ok = 0;

    if (out_free != NULL) {
        *out_free = NULL;
    }

    WB_LOCK();
    if (wb_host_present && wb_host_copy.call != NULL) {
        snapshot = wb_host_copy;
        ok = 1;
    }
    WB_UNLOCK();
    if (!ok) {
        return 1;
    }
    if (out_free != NULL) {
        *out_free = snapshot.free_buffer;
    }
    return snapshot.call(snapshot.host_ctx, method, request, request_len, response);
}

void wb_free_host_buffer_with(cliproxy_host_free_fn free_fn, void* ptr, size_t len) {
    if (free_fn != NULL && ptr != NULL) {
        free_fn(ptr, len);
    }
}

int wb_plugin_call_trampoline(const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response) {
    return cliproxyPluginCall((char*)method, (uint8_t*)request, request_len, response);
}
