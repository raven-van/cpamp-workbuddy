#ifndef WORKBUDDY_HOST_BRIDGE_H
#define WORKBUDDY_HOST_BRIDGE_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    void* ptr;
    size_t len;
} cliproxy_buffer;

typedef int  (*cliproxy_host_call_fn)(void*, const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_host_free_fn)(void*, size_t);

typedef struct {
    uint32_t abi_version;
    void* host_ctx;
    cliproxy_host_call_fn call;
    cliproxy_host_free_fn free_buffer;
} cliproxy_host_api;

typedef int  (*cliproxy_plugin_call_fn)(const char*, const uint8_t*, size_t, cliproxy_buffer*);
typedef void (*cliproxy_plugin_free_fn)(void*, size_t);
typedef void (*cliproxy_plugin_shutdown_fn)(void);

typedef struct {
    uint32_t abi_version;
    cliproxy_plugin_call_fn call;
    cliproxy_plugin_free_fn free_buffer;
    cliproxy_plugin_shutdown_fn shutdown;
} cliproxy_plugin_api;

void wb_store_host_api(const cliproxy_host_api* host);
void wb_clear_host_api(void);
int  wb_call_host_api(const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response, cliproxy_host_free_fn* out_free);
void wb_free_host_buffer_with(cliproxy_host_free_fn free_fn, void* ptr, size_t len);
int  wb_plugin_call_trampoline(const char* method, const uint8_t* request, size_t request_len, cliproxy_buffer* response);

#endif
