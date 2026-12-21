package main

/*
#cgo !windows LDFLAGS: -lpthread
#include <stdlib.h>
#include "host_bridge.h"

extern int cliproxyPluginCall(char*, uint8_t*, size_t, cliproxy_buffer*);
extern void cliproxyPluginFree(void*, size_t);
extern void cliproxyPluginShutdown(void);
*/
import "C"

import (
	"fmt"
	"math"
	"sync"
	"unsafe"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginabi"

	"github.com/raven-van/cpamp-workbuddy/internal/hostclient"
	wbplugin "github.com/raven-van/cpamp-workbuddy/internal/plugin"
)

var (
	runtimeMu sync.RWMutex
	runtime   *wbplugin.Runtime
)

func main() {}

type cgoHostInvoker struct{}

func (cgoHostInvoker) CallHost(method string, payload []byte) ([]byte, error) {
	cMethod := C.CString(method)
	defer C.free(unsafe.Pointer(cMethod))

	var reqPtr *C.uint8_t
	if len(payload) > 0 {
		cPayload := C.CBytes(payload)
		if cPayload == nil {
			return nil, fmt.Errorf("allocate host callback payload for %s", method)
		}
		defer C.free(cPayload)
		reqPtr = (*C.uint8_t)(cPayload)
	}

	var resp C.cliproxy_buffer
	var freeFn C.cliproxy_host_free_fn
	rc := C.wb_call_host_api(cMethod, reqPtr, C.size_t(len(payload)), &resp, &freeFn)

	var raw []byte
	if resp.ptr != nil && resp.len > 0 {
		if resp.len > C.size_t(math.MaxInt32) {
			C.wb_free_host_buffer_with(freeFn, resp.ptr, resp.len)
			return nil, fmt.Errorf("host callback %s response too large: %d bytes", method, uint64(resp.len))
		}
		raw = C.GoBytes(resp.ptr, C.int(resp.len))
	}
	if resp.ptr != nil {
		C.wb_free_host_buffer_with(freeFn, resp.ptr, resp.len)
	}
	if len(raw) == 0 {
		return nil, fmt.Errorf("host callback %s returned empty response (rc=%d)", method, int(rc))
	}
	return raw, nil
}

//export cliproxy_plugin_init
func cliproxy_plugin_init(host *C.cliproxy_host_api, plugin *C.cliproxy_plugin_api) (rc C.int) {
	rc = 1
	defer func() {
		if r := recover(); r != nil {
			rc = 1
		}
	}()
	if plugin == nil {
		return 1
	}
	if host != nil && uint32(host.abi_version) != pluginabi.ABIVersion {
		return 1
	}

	// Detach and shut down any previous runtime before installing the new host
	// API so its shutdown drain still talks to the host API it was created with.
	runtimeMu.Lock()
	prev := runtime
	runtime = nil
	runtimeMu.Unlock()
	if prev != nil {
		prev.Shutdown()
	}

	C.wb_store_host_api(host)

	hostClient := hostclient.New(cgoHostInvoker{})
	nextRuntime := wbplugin.New(hostClient)

	runtimeMu.Lock()
	runtime = nextRuntime
	runtimeMu.Unlock()

	plugin.abi_version = C.uint32_t(pluginabi.ABIVersion)
	plugin.call = C.cliproxy_plugin_call_fn(C.wb_plugin_call_trampoline)
	plugin.free_buffer = C.cliproxy_plugin_free_fn(C.cliproxyPluginFree)
	plugin.shutdown = C.cliproxy_plugin_shutdown_fn(C.cliproxyPluginShutdown)
	return 0
}

//export cliproxyPluginCall
func cliproxyPluginCall(method *C.char, request *C.uint8_t, requestLen C.size_t, response *C.cliproxy_buffer) (rc C.int) {
	rc = 1
	defer func() {
		if r := recover(); r != nil {
			writeCResponse(response, []byte(`{"ok":false,"error":{"code":"plugin_panic","message":"plugin panic in cliproxyPluginCall","http_status":500}}`))
			rc = 1
		}
	}()

	if response != nil {
		response.ptr = nil
		response.len = 0
	}
	if method == nil {
		writeCResponse(response, []byte(`{"ok":false,"error":{"code":"invalid_method","message":"method is required","http_status":400}}`))
		return 1
	}
	if requestLen > C.size_t(math.MaxInt32) {
		writeCResponse(response, []byte(`{"ok":false,"error":{"code":"request_too_large","message":"request exceeds maximum supported size","http_status":413}}`))
		return 1
	}

	var reqBytes []byte
	if request != nil && requestLen > 0 {
		reqBytes = C.GoBytes(unsafe.Pointer(request), C.int(requestLen))
	}

	runtimeMu.RLock()
	rt := runtime
	runtimeMu.RUnlock()
	if rt == nil {
		writeCResponse(response, []byte(`{"ok":false,"error":{"code":"not_initialized","message":"plugin runtime is not initialized","http_status":503}}`))
		return 1
	}

	raw, err := rt.HandleCall(C.GoString(method), reqBytes)
	writeCResponse(response, raw)
	if err != nil {
		return 1
	}
	return 0
}

//export cliproxyPluginFree
func cliproxyPluginFree(ptr unsafe.Pointer, _ C.size_t) {
	defer func() {
		if r := recover(); r != nil {
			_ = r
		}
	}()
	if ptr != nil {
		C.free(ptr)
	}
}

//export cliproxyPluginShutdown
func cliproxyPluginShutdown() {
	defer func() {
		if r := recover(); r != nil {
			_ = r
		}
	}()
	runtimeMu.Lock()
	rt := runtime
	runtime = nil
	runtimeMu.Unlock()

	if rt != nil {
		rt.Shutdown()
	}
	C.wb_clear_host_api()
}

func writeCResponse(response *C.cliproxy_buffer, raw []byte) {
	if response == nil || len(raw) == 0 {
		return
	}
	buf := C.CBytes(raw)
	if buf == nil {
		return
	}
	response.ptr = buf
	response.len = C.size_t(len(raw))
}
