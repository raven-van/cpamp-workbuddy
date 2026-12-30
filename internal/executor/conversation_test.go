package executor

import (
	"context"
	"net/http"
	"regexp"
	"testing"

	"github.com/router-for-me/CLIProxyAPI/v8/sdk/pluginapi"

	"github.com/raven-van/cpamp-workbuddy/internal/authstore"
	"github.com/raven-van/cpamp-workbuddy/internal/config"
	"github.com/raven-van/cpamp-workbuddy/internal/region"
)

var (
	uuidV4Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	uuidV5Re = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
)

func TestConversationIDPriorityAndDeterminism(t *testing.T) {
	cnCredA := authstore.Credential{
		Type:         region.ProviderCN,
		Realm:        string(region.RegionCN),
		UID:          "uid-conv-a",
		AccessToken:  "at-a",
		RefreshToken: "rt-a",
		CNProfile:    region.CNProfileDesktop,
	}
	cnCredB := cnCredA
	cnCredB.UID = "uid-conv-b"

	rawA, _ := authstore.Marshal(cnCredA)
	rawB, _ := authstore.Marshal(cnCredB)

	var seenHeaders []http.Header
	httpClient := &fakeHTTP{
		do: func(_ context.Context, req pluginapi.HTTPRequest) (pluginapi.HTTPResponse, error) {
			seenHeaders = append(seenHeaders, req.Headers.Clone())
			sse := "data: {\"id\":\"chatcmpl-conv\",\"object\":\"chat.completion.chunk\",\"created\":1700000000,\"model\":\"deepseek-v4.1-flash\",\"choices\":[{\"index\":0,\"delta\":{\"role\":\"assistant\",\"content\":\"ok\"},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
			return pluginapi.HTTPResponse{
				StatusCode: http.StatusOK,
				Headers:    http.Header{"Content-Type": []string{"text/event-stream"}},
				Body:       []byte(sse),
			}, nil
		},
	}

	cfg := config.Default()
	cfg.CNMaxRPM = 0
	exec := New(httpClient, nil, &fakeResolver{}, &captureLogger{}, func() config.Config { return cfg })

	run := func(req pluginapi.ExecutorRequest) http.Header {
		t.Helper()
		seenHeaders = nil
		if _, err := exec.Execute(context.Background(), req); err != nil {
			t.Fatalf("Execute error: %v", err)
		}
		if len(seenHeaders) != 1 {
			t.Fatalf("captured %d upstream requests, want 1", len(seenHeaders))
		}
		return seenHeaders[0]
	}

	// 1. Body metadata / top-level fields beat inbound headers, canonical_session_id, and messages.
	bodyCases := []struct {
		name    string
		payload string
		want    string
	}{
		{"metadata.conversation_id", `{"model":"deepseek-v4.1-flash","metadata":{"conversation_id":"body-meta-conv"},"messages":[{"role":"user","content":"hi"}]}`, "body-meta-conv"},
		{"metadata.conversationId", `{"model":"deepseek-v4.1-flash","metadata":{"conversationId":"body-meta-conv-camel"},"messages":[{"role":"user","content":"hi"}]}`, "body-meta-conv-camel"},
		{"metadata.session_id", `{"model":"deepseek-v4.1-flash","metadata":{"session_id":"body-meta-sess"},"messages":[{"role":"user","content":"hi"}]}`, "body-meta-sess"},
		{"metadata.sessionId", `{"model":"deepseek-v4.1-flash","metadata":{"sessionId":"body-meta-sess-camel"},"messages":[{"role":"user","content":"hi"}]}`, "body-meta-sess-camel"},
		{"body.conversation_id", `{"model":"deepseek-v4.1-flash","conversation_id":"body-top-conv","messages":[{"role":"user","content":"hi"}]}`, "body-top-conv"},
		{"body.conversationId", `{"model":"deepseek-v4.1-flash","conversationId":"body-top-conv-camel","messages":[{"role":"user","content":"hi"}]}`, "body-top-conv-camel"},
	}
	for _, tc := range bodyCases {
		t.Run("priority1_"+tc.name, func(t *testing.T) {
			h := run(pluginapi.ExecutorRequest{
				AuthProvider: region.ProviderCN,
				Model:        "deepseek-v4.1-flash",
				StorageJSON:  rawA,
				Headers:      http.Header{"X-Conversation-ID": []string{"hdr-conv"}},
				Metadata:     map[string]any{"canonical_session_id": "canon-1"},
				Payload:      []byte(tc.payload),
			})
			if got := h.Get("X-Conversation-ID"); got != tc.want {
				t.Fatalf("X-Conversation-ID = %q, want %q", got, tc.want)
			}
		})
	}

	// 2. Inbound request headers beat canonical_session_id and message hash.
	headerCases := []struct {
		name string
		hdr  http.Header
		want string
	}{
		{"X-Conversation-ID", http.Header{"X-Conversation-ID": []string{"hdr-upper"}}, "hdr-upper"},
		{"X-Conversation-Id", http.Header{"X-Conversation-Id": []string{"hdr-mixed"}}, "hdr-mixed"},
		{"Conversation-Id", http.Header{"Conversation-Id": []string{"hdr-short"}}, "hdr-short"},
		{"X-Session-ID", http.Header{"X-Session-ID": []string{"hdr-session"}}, "hdr-session"},
	}
	for _, tc := range headerCases {
		t.Run("priority2_"+tc.name, func(t *testing.T) {
			h := run(pluginapi.ExecutorRequest{
				AuthProvider: region.ProviderCN,
				Model:        "deepseek-v4.1-flash",
				StorageJSON:  rawA,
				Headers:      tc.hdr,
				Metadata:     map[string]any{"canonical_session_id": "canon-1"},
				Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hi"}]}`),
			})
			if got := h.Get("X-Conversation-ID"); got != tc.want {
				t.Fatalf("X-Conversation-ID = %q, want %q", got, tc.want)
			}
		})
	}

	// 3. CPA host req.Metadata["canonical_session_id"] beats message hash, is UUIDv5,
	// stable across turns, and distinct across accounts.
	t.Run("priority3_canonical_session_id", func(t *testing.T) {
		h1 := run(pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  rawA,
			Metadata:     map[string]any{"canonical_session_id": "sess-xyz-123"},
			Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"turn 1"}]}`),
		})
		h2 := run(pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  rawA,
			Metadata:     map[string]any{"canonical_session_id": "sess-xyz-123"},
			Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"completely different messages"}]}`),
		})
		hOtherAcct := run(pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  rawB,
			Metadata:     map[string]any{"canonical_session_id": "sess-xyz-123"},
			Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"turn 1"}]}`),
		})
		id1 := h1.Get("X-Conversation-ID")
		id2 := h2.Get("X-Conversation-ID")
		idOther := hOtherAcct.Get("X-Conversation-ID")
		if !uuidV5Re.MatchString(id1) {
			t.Fatalf("canonical_session_id X-Conversation-ID = %q, want UUIDv5", id1)
		}
		if id1 != id2 {
			t.Fatalf("canonical_session_id must stay identical across turns: %q vs %q", id1, id2)
		}
		if id1 == idOther {
			t.Fatalf("different UIDs must not collide for same canonical_session_id: %q", id1)
		}

		// Per-turn IDs must still be freshly generated every turn.
		for _, k := range []string{
			"X-Conversation-Request-ID",
			"X-Conversation-Message-ID",
			"X-Request-ID",
			"X-Root-Request-ID",
			"X-Trace-ID",
			"X-B3-TraceId",
			"X-B3-SpanId",
		} {
			if h1.Get(k) == "" || h2.Get(k) == "" {
				t.Fatalf("per-turn header %s must be non-empty", k)
			}
			if h1.Get(k) == h2.Get(k) {
				t.Fatalf("per-turn header %s was not regenerated across turns: %q", k, h1.Get(k))
			}
		}
	})

	// 4. Message-derived deterministic SHA-256 UUIDv5:
	// - stable across multi-turn growth (same first system + first user)
	// - supports multipart text blocks & whitespace normalization
	// - works with no system message (uses first user message)
	// - distinct across UIDs
	t.Run("priority4_message_seed_determinism_and_multipart", func(t *testing.T) {
		turn1 := run(pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  rawA,
			Payload: []byte(`{
				"model":"deepseek-v4.1-flash",
				"messages":[
					{"role":"system","content":"  You are   helpful.\n"},
					{"role":"user","content":"  Solve   2+2  "}
				]
			}`),
		})
		turn2Multipart := run(pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  rawA,
			Payload: []byte(`{
				"model":"deepseek-v4.1-flash",
				"messages":[
					{"role":"developer","content":[{"type":"text","text":"You are"},{"type":"text","text":"helpful."}]},
					{"role":"user","content":[{"type":"image_url","image_url":"https://example.com/a.png"},{"type":"text","text":"Solve 2+2"}]},
					{"role":"assistant","content":"4"},
					{"role":"user","content":"Now multiply by 10"}
				]
			}`),
		})
		otherAcct := run(pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  rawB,
			Payload: []byte(`{
				"model":"deepseek-v4.1-flash",
				"messages":[
					{"role":"system","content":"You are helpful."},
					{"role":"user","content":"Solve 2+2"}
				]
			}`),
		})
		id1 := turn1.Get("X-Conversation-ID")
		id2 := turn2Multipart.Get("X-Conversation-ID")
		idB := otherAcct.Get("X-Conversation-ID")
		if !uuidV5Re.MatchString(id1) {
			t.Fatalf("message-derived X-Conversation-ID = %q, want UUIDv5", id1)
		}
		if id1 != id2 {
			t.Fatalf("multi-turn + multipart/whitespace normalized X-Conversation-ID drifted: %q vs %q", id1, id2)
		}
		if id1 == idB {
			t.Fatalf("different UIDs must produce distinct message-derived X-Conversation-IDs: %q", id1)
		}

		// No system message: uses first user message deterministically.
		noSys1 := run(pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  rawA,
			Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"hello world"}]}`),
		})
		noSys2 := run(pluginapi.ExecutorRequest{
			AuthProvider: region.ProviderCN,
			Model:        "deepseek-v4.1-flash",
			StorageJSON:  rawA,
			Payload:      []byte(`{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":"  hello\tworld\n"},{"role":"assistant","content":"hi"},{"role":"user","content":"turn 2"}]}`),
		})
		if noSys1.Get("X-Conversation-ID") != noSys2.Get("X-Conversation-ID") {
			t.Fatalf("user-only conversation ID drifted: %q vs %q", noSys1.Get("X-Conversation-ID"), noSys2.Get("X-Conversation-ID"))
		}
		if !uuidV5Re.MatchString(noSys1.Get("X-Conversation-ID")) {
			t.Fatalf("user-only X-Conversation-ID = %q, want UUIDv5", noSys1.Get("X-Conversation-ID"))
		}
		if noSys1.Get("X-Conversation-ID") == id1 {
			t.Fatalf("user-only seed unexpectedly collided with system+user seed")
		}
	})

	// 5. Fallback to random UUIDv4 ONLY when messages contain no extractable text
	// (including on Global where ensureGlobalSystem injects a synthetic system prompt).
	t.Run("priority5_random_uuidv4_when_no_extractable_text", func(t *testing.T) {
		glCred := authstore.Credential{
			Type:         region.ProviderGlobal,
			Realm:        string(region.RegionGlobal),
			UID:          "uid-gl-empty",
			AccessToken:  "at-gl",
			RefreshToken: "rt-gl",
		}
		rawGL, _ := authstore.Marshal(glCred)

		for _, tc := range []struct {
			name     string
			provider string
			model    string
			storage  []byte
			payload  string
		}{
			{"cn_empty_messages", region.ProviderCN, "deepseek-v4.1-flash", rawA, `{"model":"deepseek-v4.1-flash","messages":[]}`},
			{"cn_whitespace_and_image_only", region.ProviderCN, "deepseek-v4.1-flash", rawA, `{"model":"deepseek-v4.1-flash","messages":[{"role":"user","content":[{"type":"image_url","image_url":"https://example.com/x.png"},{"type":"text","text":"   \n\t  "}]}]}`},
			{"global_empty_user_ignores_synthetic_system", region.ProviderGlobal, "gpt-6-astra", rawGL, `{"model":"gpt-6-astra","messages":[{"role":"user","content":"   "}]}`},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := pluginapi.ExecutorRequest{
					AuthProvider: tc.provider,
					Model:        tc.model,
					StorageJSON:  tc.storage,
					Payload:      []byte(tc.payload),
				}
				h1 := run(req)
				h2 := run(req)
				id1 := h1.Get("X-Conversation-ID")
				id2 := h2.Get("X-Conversation-ID")
				if !uuidV4Re.MatchString(id1) || !uuidV4Re.MatchString(id2) {
					t.Fatalf("empty-text fallback IDs = %q, %q; want random UUIDv4", id1, id2)
				}
				if id1 == id2 {
					t.Fatalf("empty-text fallback should generate fresh random UUIDv4s, got duplicate %q", id1)
				}
			})
		}
	})
}
