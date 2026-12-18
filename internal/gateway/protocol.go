package gateway

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"io"
	"slices"
	"strings"
)

var (
	errResourceBinding = gatewayProblem{409, "resource_binding_required"}
	invalidBody        = gatewayProblem{400, "invalid_body"}
	unsupported        = gatewayProblem{400, "unsupported_parameter"}
)

type object map[string]jsontext.Value

func (o object) text(field string) string {
	var s string
	_ = json.Unmarshal(o[field], &s)
	return s
}

// Preserve numbers, schema property order and tool arguments as raw JSON.
// The v2 decoder also rejects duplicate names (including escaped names).
func parseRequest(body []byte) (object, string, error) {
	var f object
	if json.Unmarshal(body, &f) != nil || f == nil {
		return nil, "", invalidBody
	}
	name := f.text("model")
	if strings.TrimSpace(name) == "" {
		return nil, "", gatewayProblem{400, "invalid_model"}
	}
	return f, name, nil
}

func (a *attempt) prepareRequest(f object, alias Alias) ([]byte, bool, error) {
	protocol := a.protocol
	if !slices.Contains(alias.Protocols, protocol) {
		return nil, false, gatewayProblem{400, "protocol_not_supported"}
	}
	for k := range f {
		switch k {
		case "previous_response_id", "conversation", "conversation_id", "session", "session_id", "file", "files", "file_id", "file_ids", "prompt", "vector_store_ids":
			return nil, false, errResourceBinding
		case "model", "stream", "tools", "tool_choice", "parallel_tool_calls", "temperature", "top_p", "metadata", "user", "store", "service_tier":
		case "messages", "max_tokens", "max_completion_tokens", "response_format", "stop", "frequency_penalty", "presence_penalty", "seed", "logprobs", "top_logprobs", "logit_bias", "reasoning_effort", "n", "stream_options":
			if protocol != ProtocolChat {
				return nil, false, unsupported
			}
		case "input", "instructions", "text", "max_output_tokens", "reasoning", "truncation":
			if protocol != ProtocolResponses {
				return nil, false, unsupported
			}
		default:
			return nil, false, unsupported
		}
	}
	var stream bool
	if v, ok := f["stream"]; ok && (v.Kind() == 'n' || json.Unmarshal(v, &stream) != nil) {
		return nil, false, invalidBody
	}
	if !stream && f["stream_options"] != nil {
		return nil, false, invalidBody
	}
	a.expectedChoices = 1
	if raw, ok := f["n"]; ok && (json.Unmarshal(raw, &a.expectedChoices) != nil || a.expectedChoices < 1) {
		return nil, false, invalidBody
	}
	for _, k := range []string{"max_tokens", "max_completion_tokens", "max_output_tokens"} {
		var n int
		if raw, ok := f[k]; ok && (json.Unmarshal(raw, &n) != nil || n < 1) {
			return nil, false, invalidBody
		}
	}
	if err := checkInput(f, protocol); err != nil {
		return nil, false, err
	}
	if err := checkOptions(f, protocol); err != nil {
		return nil, false, err
	}
	f["model"], _ = json.Marshal(alias.Model)
	body, err := json.Marshal(f)
	if err != nil || len(body) > maxRequestBytes {
		return nil, false, invalidBody
	}
	return body, stream, nil
}

func checkOptions(f object, protocol string) error {
	for _, k := range []string{"store", "parallel_tool_calls", "logprobs"} {
		if raw, ok := f[k]; ok && raw.Kind() != 't' && raw.Kind() != 'f' {
			return invalidBody
		}
	}
	for _, k := range []string{"temperature", "top_p", "frequency_penalty", "presence_penalty"} {
		if raw, ok := f[k]; ok && raw.Kind() != '0' {
			return invalidBody
		}
	}
	for _, k := range []string{"metadata", "text", "reasoning", "response_format", "stream_options"} {
		if raw, ok := f[k]; ok && raw.Kind() != '{' {
			return invalidBody
		}
	}
	if f["max_tokens"] != nil && f["max_completion_tokens"] != nil {
		return invalidBody
	}
	var tools []object
	if raw, ok := f["tools"]; ok && (raw.Kind() != '[' || json.Unmarshal(raw, &tools) != nil) {
		return invalidBody
	}
	if len(tools) == 0 {
		if f["parallel_tool_calls"] != nil || f["tool_choice"] != nil && f.text("tool_choice") != "none" {
			return unsupported
		}
		return nil
	}
	names := map[string]bool{}
	for _, tool := range tools {
		name := functionName(tool, protocol)
		if name == "" || names[name] {
			return unsupported
		}
		names[name] = true
	}
	if f["tool_choice"] != nil {
		switch f.text("tool_choice") {
		case "auto", "none", "required":
		default:
			var choice object
			if json.Unmarshal(f["tool_choice"], &choice) != nil || !names[functionName(choice, protocol)] {
				return unsupported
			}
		}
	}
	return nil
}

func functionName(tool object, protocol string) string {
	if tool.text("type") != "function" {
		return ""
	}
	if protocol == ProtocolChat {
		var function object
		if json.Unmarshal(tool["function"], &function) != nil {
			return ""
		}
		return function.text("name")
	}
	return tool.text("name")
}

// Only inspect protocol fields. A property called "file_id" in a function
// schema or a literal string in user text is not an upstream resource.
func checkInput(f object, protocol string) error {
	v := f["messages"]
	if protocol == ProtocolResponses {
		v = f["input"]
		if v.Kind() == '"' {
			return nil
		}
	}
	var messages []object
	if json.Unmarshal(v, &messages) != nil || len(messages) == 0 {
		return invalidBody
	}
	for _, m := range messages {
		if resource(m) {
			return errResourceBinding
		}
		switch m.text("type") {
		case "", "message":
		case "function_call", "function_call_output":
			if protocol != ProtocolResponses || m.text("call_id") == "" {
				return invalidBody
			}
			if m["output"].Kind() == '[' {
				return unsupported
			}
			continue
		default:
			return unsupported
		}
		switch m.text("role") {
		case "user", "assistant", "developer", "system":
		case "tool":
			if protocol != ProtocolChat || m.text("tool_call_id") == "" {
				return invalidBody
			}
		default:
			return invalidBody
		}
		switch m["content"].Kind() {
		case '"':
		case '[':
			var parts []object
			if json.Unmarshal(m["content"], &parts) != nil || len(parts) == 0 {
				return invalidBody
			}
			for _, p := range parts {
				if resource(p) {
					return errResourceBinding
				}
				typ := p.text("type")
				if protocol == ProtocolChat && typ != "text" || protocol == ProtocolResponses && typ != "input_text" && typ != "output_text" {
					return unsupported
				}
				if p["text"].Kind() != '"' {
					return invalidBody
				}
			}
		default:
			if m.text("role") != "assistant" || m["tool_calls"].Kind() != '[' {
				return invalidBody
			}
		}
	}
	return nil
}

func resource(o object) bool {
	for _, k := range []string{"id", "file", "file_id", "file_ids", "file_url", "conversation_id", "audio", "item_id", "previous_response_id", "session_id"} {
		if o[k] != nil {
			return true
		}
	}
	switch o.text("type") {
	case "input_file", "file", "item_reference":
		return true
	}
	return false
}

// Some single-choice sites omit index. Multiple choices must be identifiable.
func choiceIndex(raw jsontext.Value, expected int) (int, bool) {
	if raw == nil && expected == 1 {
		return 0, true
	}
	var index int
	if raw.Kind() != '0' || json.Unmarshal(raw, &index) != nil || index < 0 || index >= expected {
		return 0, false
	}
	return index, true
}

func (a *attempt) forwardJSON(r io.Reader) error {
	b, err := io.ReadAll(io.LimitReader(r, maxResponseBytes+1))
	if err != nil || len(b) > maxResponseBytes {
		return unknown
	}
	var f object
	if json.Unmarshal(b, &f) != nil || f == nil {
		return unknown
	}
	if v := f["error"]; v != nil && v.Kind() != 'n' {
		a.outcome = "FAILED"
		return gatewayProblem{502, "upstream_error"}
	}
	if a.protocol == ProtocolChat {
		var choices []struct {
			Index   jsontext.Value `json:"index"`
			Message object         `json:"message"`
			Finish  string         `json:"finish_reason"`
		}
		if json.Unmarshal(f["choices"], &choices) != nil || len(choices) != a.expectedChoices {
			return unknown
		}
		seen := make([]bool, len(choices))
		for _, c := range choices {
			index, ok := choiceIndex(c.Index, a.expectedChoices)
			if !ok || seen[index] || !finishReason(c.Finish) || c.Message == nil {
				return unknown
			}
			seen[index] = true
		}
	} else {
		switch f.text("status") {
		case "completed", "incomplete":
			if f["output"].Kind() != '[' {
				return unknown
			}
		case "failed", "cancelled":
			a.outcome = "FAILED"
			return gatewayProblem{502, "upstream_error"}
		default:
			return unknown
		}
	}
	a.outcome = "COMPLETED"
	if err := a.check(); err != nil {
		return err
	}
	a.w.Header().Set("Content-Type", "application/json")
	a.committed = true
	_, err = a.w.Write(b)
	return err
}

func finishReason(s string) bool {
	switch s {
	case "stop", "length", "tool_calls", "content_filter", "function_call":
		return true
	}
	return false
}
