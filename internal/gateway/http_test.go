package gateway

import (
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/achenglike/gather/internal/admin"
)

type mockBackend struct {
	body        []byte
	status      int
	content     string
	received    int
	beforeReply func()
	denyChannel string
}

func (m *mockBackend) Authorize(headers []string, limits admin.Limits) (admin.Access, error) {
	if len(headers) == 1 && headers[0] == "Bearer allowed" {
		if len(limits.Alias) == 0 {
			return admin.Access{}, mockProblem{403, "permission_denied"}
		}

		return admin.Access{}, nil
	}
	return admin.Access{}, mockProblem{401, "unauthorized"}
}

func (m *mockBackend) Catalog(headers []string, limits admin.Limits) (map[admin.Target]bool, error) {
	_, err := m.Authorize(headers, limits)
	result := map[admin.Target]bool{}
	for _, target := range limits.Alias {
		if target.ChannelID != m.denyChannel {
			result[target] = true
		}
	}
	return result, err
}

func (m *mockBackend) Recheck(_ admin.Access, t admin.Target, _ admin.Limits) error {
	if t.ChannelID == m.denyChannel {
		return mockProblem{403, "permission_denied"}
	}
	return nil
}

func (m *mockBackend) BusinessRoundTrip(_ context.Context, _ admin.Access, _ admin.Target, _ string, _ string, body []byte, h http.Header) (*http.Response, admin.SendState, error) {
	m.received++
	if m.beforeReply != nil {
		m.beforeReply()
	}
	m.body = append([]byte(nil), body...)
	return &http.Response{StatusCode: m.status, Header: http.Header{"Content-Type": {h.Get("Accept")}}, Body: io.NopCloser(strings.NewReader(m.content))}, admin.SentUnknown, nil
}

type mockProblem struct {
	status int
	code   string
}

func (p mockProblem) Error() string   { return p.code }
func (p mockProblem) StatusCode() int { return p.status }

func testGateway() (*Service, *mockBackend) {
	backend := new(mockBackend)
	cfg := Config{Listen: "127.0.0.1:8318", Aliases: []Alias{
		{Name: "daily-chat", ChannelID: "a", EndpointVersion: 1, Model: "upstream-chat", Protocols: []string{ProtocolChat}},
		{Name: "daily-response", ChannelID: "b", EndpointVersion: 1, Model: "upstream-response", Protocols: []string{ProtocolResponses}},
	}}
	return New(cfg, backend, slog.New(slog.DiscardHandler)), backend
}

func TestModelsAreAuthorizedAndStable(t *testing.T) {
	s, backend := testGateway()
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer allowed")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusOK || backend.received != 0 || !strings.Contains(w.Body.String(), "daily-chat") {
		t.Fatalf("code=%d body=%s received=%d", w.Code, w.Body, backend.received)
	}
}

func TestModelsHideUnauthorizedAlias(t *testing.T) {
	s, backend := testGateway()
	backend.denyChannel = "b"
	req := httptest.NewRequest(http.MethodGet, "/v1/models", nil)
	req.Header.Set("Authorization", "Bearer allowed")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusOK || strings.Contains(w.Body.String(), "daily-response") || !strings.Contains(w.Body.String(), "daily-chat") {
		t.Fatalf("code=%d body=%s", w.Code, w.Body)
	}
}

func TestPrepareRequestPreservesFieldsAndRejectsResources(t *testing.T) {
	aliases := map[string]Alias{"daily-chat": {Name: "daily-chat", Model: "upstream", Protocols: []string{ProtocolChat}}}
	fields, name, err := parseRequest([]byte(`{"model":"daily-chat","stream":true,"messages":[{"role":"user","content":"hello"}],"tools":[{"type":"function","function":{"name":"search"}}],"response_format":{"type":"json_schema"}}`))
	if err != nil {
		t.Fatal(err)
	}
	a := attempt{protocol: ProtocolChat}
	body, stream, err := a.prepareRequest(fields, aliases[name])
	if err != nil || !stream || !strings.Contains(string(body), `"model":"upstream"`) || !strings.Contains(string(body), `"tools"`) {
		t.Fatal(err, string(body))
	}
}

func TestCompleteNonStreaming(t *testing.T) {
	s, backend := testGateway()
	backend.status = 200
	backend.content = `{"id":"resp","model":"upstream-chat","choices":[{"message":{"content":"hi"},"finish_reason":"stop"}]}`
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"daily-chat","messages":[{"role":"user","content":"hello"}]}`))
	req.Header.Set("Authorization", "Bearer allowed")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusOK || backend.received != 1 || !strings.Contains(string(backend.body), `"model":"upstream-chat"`) || !strings.Contains(w.Body.String(), `"model":"upstream-chat"`) {
		t.Fatalf("code=%d body=%s upstream=%s", w.Code, w.Body, backend.body)
	}
}

func TestStreamChat(t *testing.T) {
	s, backend := testGateway()
	backend.status = 200
	backend.content = "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\ndata: {\"choices\":[{\"delta\":{},\"finish_reason\":\"stop\"}]}\n\ndata: [DONE]\n\n"
	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(`{"model":"daily-chat","stream":true,"messages":[{"role":"user","content":"hello"}]}`))
	req.Header.Set("Authorization", "Bearer allowed")
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Header().Get("Content-Type") != "text/event-stream" || !strings.Contains(w.Body.String(), "[DONE]") {
		t.Fatalf("code=%d content-type=%s body=%s", w.Code, w.Header().Get("Content-Type"), w.Body)
	}
}

func TestGatewayRejectsBeforeUpstream(t *testing.T) {
	s, backend := testGateway()
	for name, setup := range map[string]func(*http.Request){
		"missing auth":     func(_ *http.Request) {},
		"unknown model":    func(r *http.Request) { r.Header.Set("Authorization", "Bearer allowed") },
		"resource binding": func(r *http.Request) { r.Header.Set("Authorization", "Bearer allowed") },
	} {
		t.Run(name, func(t *testing.T) {
			backend.received = 0
			var body string
			switch name {
			case "unknown model":
				body = `{"model":"missing","messages":[{"role":"user","content":"hello"}]}`
			case "resource binding":
				body = `{"model":"daily-chat","previous_response_id":"r"}`
			default:
				body = `{"model":"daily-chat","messages":[{"role":"user","content":"hello"}]}`
			}
			req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", strings.NewReader(body))
			setup(req)
			req.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			s.ServeHTTP(w, req)
			if w.Code == http.StatusOK || backend.received != 0 {
				t.Fatalf("code=%d received=%d body=%s", w.Code, backend.received, w.Body)
			}
		})
	}
}

func TestInvalidIdentityBeforeLookup(t *testing.T) {
	s, _ := testGateway()
	s.aliases = nil
	for _, path := range []string{"/v1/models", "/v1/chat/completions"} {
		r := httptest.NewRequest("GET", path, nil)
		if path != "/v1/models" {
			r.Method = "POST"
		}
		r.Header.Set("Authorization", "Bearer bad")
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if w.Code != 401 {
			t.Errorf("%s returned %d", path, w.Code)
		}
	}
}
