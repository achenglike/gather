package gateway

import (
	"bufio"
	"bytes"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"
)

const maxBufferedSSE = 1 << 20

type sseEvent struct {
	raw   []byte
	event string
	data  []byte
}

// Require the empty line that dispatches an event. An EOF after a data
// line cannot turn half of a tool call into a complete event.
func readSSE(r *bufio.Reader) (sseEvent, error) {
	var e sseEvent
	var start int
	for {
		fragment, err := r.ReadSlice('\n')
		if len(e.raw)+len(fragment) > maxBufferedSSE {
			return e, unknown
		}
		e.raw = append(e.raw, fragment...)
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return e, err
		}
		line := bytes.TrimSuffix(e.raw[start:len(e.raw)-1], []byte("\r"))
		start = len(e.raw)
		if !utf8.Valid(line) || bytes.ContainsRune(line, '\r') {
			return e, unknown
		}
		if len(line) == 0 {
			e.data = bytes.TrimSuffix(e.data, []byte("\n"))
			return e, nil
		}
		field, value, _ := bytes.Cut(line, []byte(":"))
		value = bytes.TrimPrefix(value, []byte(" "))
		switch string(field) {
		case "event":
			e.event = string(value)
		case "data":
			e.data = append(e.data, value...)
			e.data = append(e.data, '\n')
		}
	}
}

type eventKind int

const (
	prelude eventKind = iota
	output
	terminal
	failure
	invalid
)

type chatState map[int]bool // only allocate entries for choices received from the site

func (state chatState) classify(data []byte, expected int) eventKind {
	if string(data) == "[DONE]" {
		if len(state) != expected {
			return invalid
		}
		for _, done := range state {
			if !done {
				return invalid
			}
		}
		return terminal
	}
	var chunk struct {
		Error   object `json:"error"`
		Choices []struct {
			Index  jsontext.Value `json:"index"`
			Delta  object         `json:"delta"`
			Finish *string        `json:"finish_reason"`
		} `json:"choices"`
		Usage object `json:"usage"`
	}
	if json.Unmarshal(data, &chunk) != nil {
		return invalid
	}
	if chunk.Error != nil {
		return failure
	}
	if len(chunk.Choices) == 0 && chunk.Usage == nil {
		return invalid
	}
	kind := prelude
	for _, choice := range chunk.Choices {
		index, ok := choiceIndex(choice.Index, expected)
		if !ok || state[index] || choice.Finish != nil && !finishReason(*choice.Finish) {
			return invalid
		}
		state[index] = choice.Finish != nil
		d := choice.Delta
		if d == nil && choice.Finish == nil {
			return invalid
		}
		for _, key := range []string{"content", "refusal", "reasoning_content", "reasoning"} {
			if v := d[key]; v != nil && v.Kind() != 'n' && v.Kind() != '"' {
				return invalid
			}
			if d.text(key) != "" {
				kind = output
			}
		}
		if v := d["tool_calls"]; v != nil && v.Kind() != 'n' {
			var tools []struct {
				Function object `json:"function"`
			}
			if json.Unmarshal(v, &tools) != nil {
				return invalid
			}
			for _, tool := range tools {
				if tool.Function.text("arguments") != "" || tool.Function.text("name") != "" {
					kind = output
				}
			}
		}
	}
	return kind
}

func responseKind(e sseEvent) eventKind {
	var f object
	if json.Unmarshal(e.data, &f) != nil || f == nil {
		return invalid
	}
	typ := f.text("type")
	if typ == "" {
		typ = e.event
	}
	if e.event != "" && e.event != typ {
		return invalid
	}
	switch typ {
	case "response.failed", "error":
		return failure
	case "response.completed", "response.incomplete":
		var response object
		if json.Unmarshal(f["response"], &response) != nil || response.text("status") != strings.TrimPrefix(typ, "response.") || response["error"] != nil && response["error"].Kind() != 'n' {
			return invalid
		}
		return terminal
	case "response.output_text.delta", "response.function_call_arguments.delta", "response.refusal.delta", "response.reasoning_text.delta", "response.reasoning_summary_text.delta":
		if f["delta"].Kind() != '"' {
			return invalid
		}
		if f.text("delta") != "" {
			return output
		}
	default:
		if !strings.HasPrefix(typ, "response.") {
			return invalid
		}
	}
	return prelude
}

func (a *attempt) stream(body io.Reader, timer *time.Timer) error {
	reader := bufio.NewReader(io.LimitReader(body, maxResponseBytes))
	var pending []byte
	choices := chatState{}
	controller := http.NewResponseController(a.w)
	for {
		e, err := readSSE(reader)
		if err != nil {
			return unknown
		}
		kind := prelude
		if len(e.data) != 0 {
			if a.protocol == ProtocolChat {
				kind = choices.classify(e.data, a.expectedChoices)
			} else {
				kind = responseKind(e)
			}
		}
		switch kind {
		case invalid:
			return unknown
		case failure:
			a.outcome = "FAILED"
			if !a.committed {
				return gatewayProblem{502, "upstream_error"}
			}
			// Preserve the protocol error signal, never the site's diagnostic text.
			if a.protocol == ProtocolResponses {
				e.raw = []byte("event: error\ndata: {\"type\":\"error\",\"code\":\"upstream_error\",\"message\":\"upstream_error\"}\n\n")
			} else {
				e.raw = []byte("data: {\"error\":{\"message\":\"upstream_error\"}}\n\n")
			}
		case terminal:
			a.outcome = "COMPLETED"
		}
		if !a.committed {
			if len(pending)+len(e.raw) > maxBufferedSSE {
				if kind == terminal {
					return gatewayProblem{502, "sse_buffer_limit"}
				}
				return unknown
			}
			pending = append(pending, e.raw...)
			if kind == prelude {
				continue
			}
			if !timer.Stop() {
				if kind == terminal {
					return gatewayProblem{504, "first_output_timeout"}
				}
				return unknown
			}
			e.raw = pending
			pending = nil
		}
		if err := a.check(); err != nil {
			return err
		}
		if !a.committed {
			a.w.Header().Set("Content-Type", "text/event-stream")
			a.committed = true
		}
		if _, err := a.w.Write(e.raw); err != nil {
			return err
		}
		if err := controller.Flush(); err != nil {
			return err
		}
		if kind == terminal || kind == failure {
			return nil
		}
	}
}
