package gateway

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/achenglike/gather/internal/admin"
)

const chatBody = `{"model":"daily-chat","messages":[{"role":"user","content":"hello"}]}`
const responseBody = `{"model":"daily-response","input":"hello"}`
const chatJSON = `{"model":"original","choices":[{"message":{"content":"hi"},"finish_reason":"stop"}]}`
const responseJSON = `{"model":"original","status":"completed","output":[]}`

func call(s *Service, path, body string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", "/v1/"+path, strings.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer allowed")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func TestRejectInvalidParameters(t *testing.T) {
	s, m := testGateway()
	for _, tc := range []struct {
		path, body string
		status     int
	}{
		{"chat/completions", `{"model":"daily-chat","messages":[],"stream":null}`, 400},
		{"chat/completions", strings.TrimSuffix(chatBody, "}") + `,"n":null}`, 400},
		{"chat/completions", strings.TrimSuffix(chatBody, "}") + `,"n":0}`, 400},
		{"chat/completions", `{"model":"daily-chat","model":"daily-chat"}`, 400},
		{"chat/completions", `{"model":"daily-chat","input":"test"}`, 400},
		{"chat/completions", `{"model":"daily-chat","messages":[{"role":"user","content":[{"type":"file","file":{"file_id":"x"}}]}]}`, 409},
		{"responses", `{"model":"daily-response","input":[{"type":"item_reference","id":"x"}]}`, 409},
		{"responses", `{"model":"daily-response","input":"ok","previous_response_id":"x"}`, 409},
		{"responses", `{"model":"daily-response","input":"ok","tools":[{"type":"web_search"}]}`, 400},
		{"responses", `{"model":"daily-response","input":"ok","conversation":"c"}`, 409},
		{"responses", `{"model":"daily-response","input":"ok","mystery":true}`, 400},
		{"responses", chatBody, 400},
		{"responses", strings.Repeat("a", maxRequestBytes+1), 400},
	} {
		w := call(s, tc.path, tc.body)
		if w.Code != tc.status || m.received != 0 {
			t.Fatal(tc.path, tc.status, w.Code, m.received)
		}
	}
	m.denyChannel = "a"
	if w := call(s, "chat/completions", chatBody); w.Code != 403 || m.received != 0 {
		t.Fatal(w.Code)
	}
}

func TestNativeJSON(t *testing.T) {
	for _, tc := range []struct {
		path, body, answer string
		status             int
	}{
		{"chat/completions", chatBody, chatJSON, 200},
		{"responses", responseBody, responseJSON, 200},
		{"chat/completions", chatBody, `{"choices":[]}`, 503},
		{"chat/completions", chatBody, `{"error":{"message":"private"}}`, 502},
		{"responses", responseBody, chatJSON, 503},
		{"responses", responseBody, `{"status":"in_progress"}`, 503},
		{"responses", responseBody, "", 503},
		{"responses", responseBody, "{", 503},
		{"responses", responseBody, `{"status":"failed","error":{"message":"private"}}`, 502},
	} {
		s, m := testGateway()
		m.status, m.content = 200, tc.answer
		w := call(s, tc.path, tc.body)
		if w.Code != tc.status || m.received != 1 || w.Header().Get("X-Request-ID") == "" || strings.Contains(w.Body.String(), "private") {
			t.Fatal(w.Code, w.Body.String())
		}
		if tc.status == 200 && w.Body.String() != tc.answer {
			t.Fatal("changed response")
		}
		if tc.status == 503 && !strings.Contains(w.Body.String(), "outcome_unknown") {
			t.Fatal("missing unknown outcome")
		}
	}
}

type localBackend struct {
	*mockBackend
	server *httptest.Server
}

func (m *localBackend) BusinessRoundTrip(ctx context.Context, _ admin.Access, _ admin.Target, route, method string, body []byte, h http.Header) (*http.Response, admin.SendState, error) {
	r, err := http.NewRequestWithContext(ctx, method, m.server.URL+"/"+route, bytes.NewReader(body))
	if err != nil {
		return nil, admin.NotSent, err
	}
	r.Header = h
	res, err := m.server.Client().Transport.RoundTrip(r)
	return res, admin.SentUnknown, err
}

const chatStart = ": ping\r\n\r\ndata: " + `{"choices":[{"delta":{"role":"assistant","content":""}}]}` + "\r\n\r\n"
const chatTool = "data: " + `{"choices":[{"delta":{"tool_calls":[{"index":0,"id":"t1","function":{"name":"find","arguments":"{\"q\":"}}]}}]}` + "\n\n"
const chatEnd = "data: " + `{"choices":[{"delta":{},"finish_reason":"tool_calls"}]}` + "\n\ndata: [DONE]\n\n"
const responseStart = "event: response.created\ndata: {\"type\":\"response.created\"}\n\n"
const responseDelta = "event: response.output_text.delta\r\ndata: {\"type\":\"response.output_text.delta\",\r\ndata: \"delta\":\"你好\"}\r\n\r\n"
const responseEnd = "event: response.completed\ndata: " + `{"type":"response.completed","response":{"status":"completed"}}` + "\n\n"

func TestNativeStreams(t *testing.T) {
	for _, tc := range []struct {
		name, events     string
		responses, abort bool
		status           int
	}{
		{"chat", chatStart + chatTool + "data: " + `{"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"\"你好\"}"}}]}}]}` + "\n\n" + chatEnd, false, false, 200},
		{"responses", responseStart + responseDelta + responseEnd, true, false, 200},
		{"refusal", "data: " + `{"type":"response.refusal.delta","delta":"no"}` + "\n\n" + responseEnd, true, false, 200},
		{"incomplete", "data: " + `{"type":"response.incomplete","response":{"status":"incomplete"}}` + "\n\n", true, false, 200},
		{"role only", chatStart, false, false, 503},
		{"created only", responseStart, true, false, 503},
		{"invalid terminal", responseStart + "event: response.completed\ndata: {}\n\n", true, false, 503},
		{"tool cut", chatStart + chatTool, false, true, 200},
		{"text cut", responseStart + responseDelta, true, true, 200},
		{"unterminated event", chatStart + strings.TrimSpace(chatEnd), false, false, 503},
		{"no finish", chatStart + "data: [DONE]\n\n", false, false, 503},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, m := testGateway()
			var logs bytes.Buffer
			s.log = slog.New(slog.NewJSONHandler(&logs, nil))
			var received atomic.Int64
			u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				received.Add(1)
				w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
				for i := 0; i < len(tc.events); i++ {
					w.Write([]byte{tc.events[i]})
					w.(http.Flusher).Flush()
				}
			}))
			defer u.Close()
			s.admin = &localBackend{m, u}
			g := httptest.NewServer(s)
			defer g.Close()
			body, path := chatBody, "chat/completions"
			if tc.responses {
				body, path = responseBody, "responses"
			}
			body = strings.TrimSuffix(body, "}") + `,"stream":true}`
			req, _ := http.NewRequestWithContext(t.Context(), "POST", g.URL+"/v1/"+path, strings.NewReader(body))
			req.Header.Set("Authorization", "Bearer allowed")
			req.Header.Set("Content-Type", "application/json")
			resp, err := g.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(resp.Body)
			resp.Body.Close()
			g.Close()
			if resp.StatusCode != tc.status || received.Load() != 1 || errors.Is(err, io.ErrUnexpectedEOF) != tc.abort {
				t.Fatal(resp.StatusCode, err, received.Load(), string(b))
			}
			if tc.status == 200 && string(b) != tc.events {
				t.Fatal("lost or fabricated event", string(b))
			}
			if tc.status == 503 && (!bytes.Contains(b, []byte("outcome_unknown")) || bytes.Contains(b, []byte("data:"))) {
				t.Fatal(string(b))
			}
			if tc.abort && (!strings.Contains(logs.String(), `"committed":true`) || !strings.Contains(logs.String(), `"outcome":"SENT_UNKNOWN"`)) {
				t.Fatal(logs.String())
			}
		})
	}
}

func TestFirstOutputTimeout(t *testing.T) {
	s, m := testGateway()
	s.firstOutput = 200 * time.Millisecond
	stopped := make(chan struct{})
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(stopped)
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, chatStart)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer u.Close()
	s.admin = &localBackend{m, u}
	w := call(s, "chat/completions", strings.TrimSuffix(chatBody, "}")+`,"stream":true}`)
	if w.Code != 503 || !strings.Contains(w.Body.String(), "outcome_unknown") {
		t.Fatal(w.Code, w.Body.String())
	}
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("upstream not canceled")
	}
}

func TestClientCancellation(t *testing.T) {
	s, m := testGateway()
	stopped := make(chan struct{})
	u := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(stopped)
		io.Copy(io.Discard, r.Body)
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, chatTool)
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	}))
	defer u.Close()
	s.admin = &localBackend{m, u}
	g := httptest.NewServer(s)
	defer g.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 3*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST", g.URL+"/v1/chat/completions", strings.NewReader(strings.TrimSuffix(chatBody, "}")+`,"stream":true}`))
	req.Header.Set("Authorization", "Bearer allowed")
	req.Header.Set("Content-Type", "application/json")
	resp, err := g.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	cancel()
	resp.Body.Close()
	select {
	case <-stopped:
	case <-time.After(2 * time.Second):
		t.Fatal("client cancellation not propagated")
	}
}

func TestUpstreamErrorsAndRecheck(t *testing.T) {
	for _, tc := range []struct {
		status, want int
		code         string
	}{
		{401, 502, "upstream_unauthorized"}, {400, 400, "upstream_rejected"}, {429, 503, "upstream_limited"}, {502, 503, "outcome_unknown"}, {307, 503, "outcome_unknown"},
	} {
		s, m := testGateway()
		m.status, m.content = tc.status, "synthetic-secret"
		w := call(s, "responses", responseBody)
		if w.Code != tc.want || m.received != 1 || strings.Contains(w.Body.String(), m.content) || !strings.Contains(w.Body.String(), tc.code) {
			t.Fatal(w.Code, w.Body.String())
		}
	}
	s, m := testGateway()
	m.status, m.content = 200, chatJSON
	m.beforeReply = func() { m.denyChannel = "a" }
	w := call(s, "chat/completions", chatBody)
	if w.Code != 403 || m.received != 1 || strings.Contains(w.Body.String(), "original") {
		t.Fatal(w.Code, w.Body.String())
	}
}

func TestStrictToolSnapshots(t *testing.T) {
	for _, tc := range []struct{ path, request, reply, name, model string }{
		{"chat/completions", `{"model":"daily-chat","messages":[{"role":"system","content":"hello"},{"role":"user","content":"next"}],"seed":9007199254740993,"temperature":0.1,"response_format":{"type":"json_schema","json_schema":{"name":"test","strict":true,"schema":{"type":"object"}}},"tools":[{"type":"function","function":{"name":"run","strict":true,"parameters":{"properties":{"file_id":{"type":"string"}}}}}]}`, chatJSON, "daily-chat", "upstream-chat"},
		{"responses", `{"model":"daily-response","input":"hello","tools":[{"type":"function","name":"run","strict":true}],"tool_choice":{"type":"function","name":"run"},"text":{"format":{"type":"json_schema","strict":true,"name":"example","schema":{"type":"object"}}}}`, responseJSON, "daily-response", "upstream-response"},
	} {
		s, m := testGateway()
		m.status, m.content = 200, tc.reply
		w := call(s, tc.path, tc.request)
		if w.Code != 200 || m.received != 1 {
			t.Fatal(w.Code, w.Body)
		}
		before, _, err := parseRequest([]byte(strings.Replace(tc.request, tc.name, tc.model, 1)))
		after, _, err2 := parseRequest(m.body)
		if err != nil || err2 != nil || !reflect.DeepEqual(before, after) {
			t.Fatal("changed JSON values", err, err2)
		}
	}
}

func TestCatalogAfterFailure(t *testing.T) {
	s, m := testGateway()
	m.status = 502
	call(s, "chat/completions", chatBody)
	r := httptest.NewRequest("GET", "/v1/models", nil)
	r.Header.Set("Authorization", "Bearer allowed")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	if !strings.Contains(w.Body.String(), `"status":"unavailable"`) || !strings.Contains(w.Body.String(), "daily-chat") || m.received != 1 {
		t.Fatal(w.Body.String())
	}
}

func TestStreamLimitsAndFailure(t *testing.T) {
	s, m := testGateway()
	m.status = 200
	body := strings.TrimSuffix(responseBody, "}") + `,"stream":true}`
	for _, data := range []string{strings.Repeat("x", maxBufferedSSE+1), strings.Repeat(":"+strings.Repeat("y", 4096)+"\n\n", 257)} {
		m.content = data + responseEnd
		w := call(s, "responses", body)
		if w.Code != 503 || strings.Contains(w.Body.String(), "response.completed") {
			t.Fatal("accepted excessive prelude")
		}
	}
	m.content = responseStart + responseDelta + "event: response.failed\ndata: " + `{"type":"response.failed","response":{"status":"failed","error":{"message":"private"}}}` + "\n\n"
	w := call(s, "responses", body)
	if !strings.Contains(w.Body.String(), "upstream_error") || strings.Contains(w.Body.String(), "private") {
		t.Fatal(w.Body)
	}
}

func TestChatChoiceCount(t *testing.T) {
	const zero = `{"index":0,"message":{"content":"a"},"finish_reason":"stop"}`
	const one = `{"index":1,"message":{"content":"b"},"finish_reason":"stop"}`
	body := strings.TrimSuffix(chatBody, "}") + `,"n":2}`
	for _, tc := range []struct {
		choices string
		status  int
	}{
		{one + "," + zero, 200},
		{zero, 503},
		{zero + "," + zero, 503},
		{zero + "," + strings.Replace(one, "1", "2", 1), 503},
		{zero + "," + strings.Replace(one, `"index":1,`, "", 1), 503},
	} {
		s, m := testGateway()
		m.status, m.content = 200, `{"choices":[`+tc.choices+`]}`
		w := call(s, "chat/completions", body)
		if w.Code != tc.status || m.received != 1 || !bytes.Contains(m.body, []byte(`"n":2`)) {
			t.Error(w.Code, m.received, w.Body.String())
		}
	}
}

func TestChatStreamChoices(t *testing.T) {
	const first = "data: " + `{"choices":[{"index":1,"delta":{"content":"a"},"finish_reason":"stop"}]}` + "\n\n"
	const second = "data: " + `{"choices":[{"index":0,"delta":{"content":"b"},"finish_reason":"stop"}]}` + "\n\n"
	const done = "data: [DONE]\n\n"
	body := strings.TrimSuffix(chatBody, "}") + `,"n":2,"stream":true}`
	for _, tc := range []struct {
		events, want string
		status       int
	}{
		{first + second + done, first + second + done, 200},
		{first + done, first, 200},
		{first + first + done, first, 200},
		{strings.Replace(first, "1", "2", 1) + second + done, "", 503},
		{strings.Replace(first, `"index":1,`, "", 1) + second + done, "", 503},
		{"data: " + `{"choices":[{"index":0,"delta":{},"finish_reason":"stop"}]}` + "\n\n" + done, "", 503},
	} {
		s, m := testGateway()
		m.status, m.content = 200, tc.events
		var logs bytes.Buffer
		s.log = slog.New(slog.NewJSONHandler(&logs, nil))
		g := httptest.NewServer(s)
		req, _ := http.NewRequestWithContext(t.Context(), "POST", g.URL+"/v1/chat/completions", strings.NewReader(body))
		req.Header.Set("Authorization", "Bearer allowed")
		req.Header.Set("Content-Type", "application/json")
		resp, err := g.Client().Do(req)
		if err != nil {
			g.Close()
			t.Fatal(err)
		}
		b, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		g.Close()
		if resp.StatusCode != tc.status || m.received != 1 || strings.Contains(logs.String(), `"outcome":"COMPLETED"`) != (tc.want == tc.events) {
			t.Error(resp.StatusCode, m.received, logs.String())
		}
		if tc.status == 503 {
			if !bytes.Contains(b, []byte("outcome_unknown")) || bytes.Contains(b, []byte("data:")) {
				t.Error(string(b))
			}
		} else if string(b) != tc.want || errors.Is(err, io.ErrUnexpectedEOF) != (tc.events != tc.want) {
			t.Error(string(b), err)
		}
	}
}

func TestSSETerminalBufferLimit(t *testing.T) {
	body := strings.TrimSuffix(responseBody, "}") + `,"stream":true}`
	for _, extra := range []int{0, 1} {
		s, m := testGateway()
		var logs bytes.Buffer
		s.log = slog.New(slog.NewJSONHandler(&logs, nil))
		m.status = 200
		m.content = ":" + strings.Repeat("x", maxBufferedSSE-len(responseEnd)-3+extra) + "\n\n" + responseEnd
		w := call(s, "responses", body)
		if m.received != 1 || !strings.Contains(logs.String(), `"outcome":"COMPLETED"`) {
			t.Fatal(m.received, logs.String())
		}
		if extra == 0 {
			if w.Code != 200 || w.Body.String() != m.content {
				t.Fatal(w.Code, w.Body.Len())
			}
			continue
		}
		if w.Code != 502 || !strings.Contains(w.Body.String(), "sse_buffer_limit") || !strings.Contains(logs.String(), `"committed":false`) || !strings.Contains(logs.String(), "sse_buffer_limit") {
			t.Fatal(w.Code, w.Body.Len(), logs.String())
		}
		if _, ok := s.observations.Load(s.aliases["daily-response"].target()); ok {
			t.Fatal("recorded delivery as successful")
		}
	}
}

func TestSSETerminalAfterDeadline(t *testing.T) {
	expired := make(chan struct{})
	timer := time.AfterFunc(0, func() { close(expired) })
	<-expired
	w := httptest.NewRecorder()
	a := attempt{w: w, protocol: ProtocolResponses, outcome: "SENT_UNKNOWN"}
	err := a.stream(strings.NewReader(responseEnd), timer)
	if err != (gatewayProblem{504, "first_output_timeout"}) || a.outcome != "COMPLETED" || a.committed || w.Body.Len() != 0 {
		t.Fatal(err, a.outcome, a.committed, w.Body.Len())
	}
}
