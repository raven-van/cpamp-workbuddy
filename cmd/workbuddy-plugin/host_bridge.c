#include "host_bridge.h"

#include <pthread.h>
#include <string.h>

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);

static pthread_mutex_t wb_host_mu = PTHREAD_MUTEX_INITIALIZER;
static cliproxy_host_api wb_host_copy;
static int wb_host_present = 0;

void wb_store_host_api(const cliproxy_host_api* host) {
    pthread_mutex_lock(&wb_host_mu);
    if (host != NULL) {
        wb_host_copy = *host;
        wb_host_present = 1;
    } else {
        memset(&wb_host_copy, 0, sizeof(wb_host_copy));
        wb_host_present = 0;
    }
    pthread_mutex_unlock(&wb_host_mu);
}

void wb_clear_host_api(void) {
    pthread_mutex_lock(&wb_host_mu);
    memset(&wb_host_copy, 0, sizeof(wb_host_copy));
    wb_host_present = 0;
    pthread_mutex_unlock(&wb_host_mu);
}

int wb_call_host_api(const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response, cliproxy_host_free_fn* out_free) {
    cliproxy_host_api snapshot;
    int ok = 0;

    if (out_free != NULL) {
        *out_free = NULL;
    }

    pthread_mutex_lock(&wb_host_mu);
    if (wb_host_present && wb_host_copy.call != NULL) {
        snapshot = wb_host_copy;
        ok = 1;
    }
    pthread_mutex_unlock(&wb_host_mu);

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
