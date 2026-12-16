//go:build linux && cgo

// Package abihost implements a minimal C-ABI dlopen/dlsym host harness matching
// CLIProxyAPI v8's cliproxy_host_api / cliproxy_plugin_api contract for
// integration-testing the compiled -buildmode=c-shared plugin binary.
package abihost

/*
#cgo linux LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    void* ptr;
    size_t len;
} wb_abi_buffer;

typedef int  (*wb_abi_host_call_fn)(void*, const char*, const uint8_t*, size_t, wb_abi_buffer*);
typedef void (*wb_abi_host_free_fn)(void*, size_t);

typedef struct {
    uint32_t abi_version;
    void* host_ctx;
    wb_abi_host_call_fn call;
    wb_abi_host_free_fn free_buffer;
} wb_abi_host_api;

typedef int  (*wb_abi_plugin_call_fn)(const char*, const uint8_t*, size_t, wb_abi_buffer*);
typedef void (*wb_abi_plugin_free_fn)(void*, size_t);
typedef void (*wb_abi_plugin_shutdown_fn)(void);

typedef struct {
    uint32_t abi_version;
    wb_abi_plugin_call_fn call;
    wb_abi_plugin_free_fn free_buffer;
    wb_abi_plugin_shutdown_fn shutdown;
} wb_abi_plugin_api;

typedef int (*wb_abi_plugin_init_fn)(const wb_abi_host_api*, wb_abi_plugin_api*);

extern int wbGoABIHostCall(void* host_ctx, char* method, uint8_t* req, size_t req_len, wb_abi_buffer* resp);
extern void wbGoABIHostFree(void* ptr, size_t len);

static int wb_c_host_call_trampoline(void* host_ctx, const char* method, const uint8_t* req, size_t req_len, wb_abi_buffer* resp) {
    return wbGoABIHostCall(host_ctx, (char*)method, (uint8_t*)req, req_len, resp);
}

static void wb_c_host_free_trampoline(void* ptr, size_t len) {
    wbGoABIHostFree(ptr, len);
}

static void* wb_abi_dlopen(const char* path, char** err_out) {
    void* h = dlopen(path, RTLD_NOW | RTLD_LOCAL);
    if (h == NULL && err_out != NULL) {
        const char* e = dlerror();
        if (e != NULL) {
            *err_out = strdup(e);
        }
    }
    return h;
}

static int wb_abi_init_plugin(void* handle, uintptr_t host_id, uint32_t abi_ver, wb_abi_plugin_api* out_api, char** err_out) {
    wb_abi_plugin_init_fn init_fn = (wb_abi_plugin_init_fn)dlsym(handle, "cliproxy_plugin_init");
    if (init_fn == NULL) {
        if (err_out != NULL) {
            const char* e = dlerror();
            *err_out = strdup(e != NULL ? e : "dlsym cliproxy_plugin_init failed");
        }
        return -1;
    }
    // Deliberately stack-allocated host_api to verify the plugin copies it by value.
    wb_abi_host_api host_api;
    host_api.abi_version = abi_ver;
    host_api.host_ctx = (void*)host_id;
    host_api.call = wb_c_host_call_trampoline;
    host_api.free_buffer = wb_c_host_free_trampoline;
    return init_fn(&host_api, out_api);
}

static int wb_abi_call_plugin(wb_abi_plugin_api* api, const char* method, const uint8_t* req, size_t req_len, wb_abi_buffer* resp) {
    if (api == NULL || api->call == NULL) {
        return -1;
    }
    return api->call(method, req, req_len, resp);
}

static void wb_abi_free_plugin_buf(wb_abi_plugin_api* api, void* ptr, size_t len) {
    if (api != NULL && api->free_buffer != NULL && ptr != NULL) {
        api->free_buffer(ptr, len);
    }
}

static void wb_abi_shutdown_plugin(wb_abi_plugin_api* api) {
    if (api != NULL && api->shutdown != NULL) {
        api->shutdown();
    }
}
*/
import "C"

import (
	"fmt"
	"sync"
	"sync/atomic"
	"unsafe"
)

// HostHandler handles host.* callbacks invoked by the loaded shared library.
type HostHandler func(method string, payload []byte) []byte

var (
	handlersMu  sync.RWMutex
	handlers    = make(map[uintptr]HostHandler)
	nextHostSeq atomic.Uintptr
)

//export wbGoABIHostCall
func wbGoABIHostCall(hostCtx unsafe.Pointer, cMethod *C.char, cReq *C.uint8_t, reqLen C.size_t, resp *C.wb_abi_buffer) C.int {
	if resp != nil {
		resp.ptr = nil
		resp.len = 0
	}
	id := uintptr(hostCtx)
	handlersMu.RLock()
	fn := handlers[id]
	handlersMu.RUnlock()
	if fn == nil {
		return 1
	}

	method := C.GoString(cMethod)
	var payload []byte
	if cReq != nil && reqLen > 0 {
		payload = C.GoBytes(unsafe.Pointer(cReq), C.int(reqLen))
	}
	raw := fn(method, payload)
	if resp != nil && len(raw) > 0 {
		resp.ptr = C.CBytes(raw)
		resp.len = C.size_t(len(raw))
	}
	return 0
}

//export wbGoABIHostFree
func wbGoABIHostFree(ptr unsafe.Pointer, _ C.size_t) {
	if ptr != nil {
		C.free(ptr)
	}
}

// LoadedPlugin holds an initialized C-ABI plugin function table.
type LoadedPlugin struct {
	ABIVersion uint32
	api        C.wb_abi_plugin_api
	hostID     uintptr
	closed     sync.Once
}

// Open dlopens soPath, resolves cliproxy_plugin_init, and initializes the plugin.
func Open(soPath string, abiVersion uint32, handler HostHandler) (*LoadedPlugin, error) {
	cPath := C.CString(soPath)
	defer C.free(unsafe.Pointer(cPath))

	var cErr *C.char
	handle := C.wb_abi_dlopen(cPath, &cErr)
	if handle == nil {
		msg := ""
		if cErr != nil {
			msg = C.GoString(cErr)
			C.free(unsafe.Pointer(cErr))
		}
		return nil, fmt.Errorf("dlopen %s: %s", soPath, msg)
	}

	hostID := nextHostSeq.Add(1)
	handlersMu.Lock()
	handlers[hostID] = handler
	handlersMu.Unlock()

	var api C.wb_abi_plugin_api
	rc := C.wb_abi_init_plugin(handle, C.uintptr_t(hostID), C.uint32_t(abiVersion), &api, &cErr)
	if rc != 0 {
		handlersMu.Lock()
		delete(handlers, hostID)
		handlersMu.Unlock()
		msg := ""
		if cErr != nil {
			msg = C.GoString(cErr)
			C.free(unsafe.Pointer(cErr))
		}
		return nil, fmt.Errorf("cliproxy_plugin_init rc=%d: %s", int(rc), msg)
	}
	if api.call == nil || api.free_buffer == nil {
		return nil, fmt.Errorf("plugin function table is incomplete")
	}
	return &LoadedPlugin{
		ABIVersion: uint32(api.abi_version),
		api:        api,
		hostID:     hostID,
	}, nil
}

// Call invokes a plugin RPC method across the C ABI.
func (p *LoadedPlugin) Call(method string, payload []byte) ([]byte, int) {
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))

	var reqPtr *C.uint8_t
	if len(payload) > 0 {
		cBytes := C.CBytes(payload)
		defer C.free(cBytes)
		reqPtr = (*C.uint8_t)(cBytes)
	}
	var resp C.wb_abi_buffer
	rc := C.wb_abi_call_plugin(&p.api, cMethod, reqPtr, C.size_t(len(payload)), &resp)
	var raw []byte
	if resp.ptr != nil && resp.len > 0 {
		raw = C.GoBytes(resp.ptr, C.int(resp.len))
	}
	if resp.ptr != nil {
		C.wb_abi_free_plugin_buf(&p.api, resp.ptr, resp.len)
	}
	return raw, int(rc)
}

// Shutdown invokes the plugin's C-ABI shutdown function and unregisters the host callback.
func (p *LoadedPlugin) Shutdown() {
	if p == nil {
		return
	}
	p.closed.Do(func() {
		C.wb_abi_shutdown_plugin(&p.api)
		handlersMu.Lock()
		delete(handlers, p.hostID)
		handlersMu.Unlock()
	})
}
