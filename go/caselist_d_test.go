package verdifaxmcp

// Case list group d (December 8, 2026): the AI-agent connector rows of
// business-records/case-list/D-accounts-reports.md. Each test checks the
// "Right answer" column against the connector as it now stands. The local
// stand-in API answers with the texts and shapes the Verdifax server uses;
// nothing reaches api.verdifax.com.

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// dMcpMemberTools are the tools that use the member key.
func dMcpMemberTools() []string {
	var out []string
	for _, name := range ToolNames() {
		if contract.Implementation.Uses[name] == "api_key" {
			out = append(out, name)
		}
	}
	return out
}

// dMcpArgs are valid arguments for each tool, so a refusal can only come
// from the grants check or the API.
func dMcpArgs(name string) map[string]any {
	switch name {
	case "get_record":
		return map[string]any{"run_id": 8}
	case "get_signoffs":
		return map[string]any{"run_id": 8}
	case "test_policy":
		return map[string]any{"inputs": map[string]any{}, "document_hash": strings.Repeat("d", 64)}
	case "seal_decision":
		return claimArgs
	case "prepare_signoff":
		return map[string]any{"kind": "record", "run_id": 3, "digest": strings.Repeat("1", 64), "decision": "approve"}
	case "verify_record":
		return map[string]any{"path": "records/bundle.json"}
	case "verify_feed":
		return map[string]any{"path": "feed.json"}
	}
	return map[string]any{}
}

// D-connector-06: a member key whose GET /stats answer carries no
// allowed-tools header starts with no list, and every tool is allowed: each
// member-key tool reaches the API.
func TestCaseD_Connector06_NoListMeansEveryToolIsAllowed(t *testing.T) {
	api := startAPI(t, func(e recorded) *answer {
		if a := keyCheck(e, nil); a != nil {
			return a
		}
		return &answer{status: 404, body: map[string]any{"ok": false, "error": "run not found"}}
	})
	cfg, grants, err := Prepare(context.Background(), envOf(map[string]string{"VERDIFAX_BASE_URL": api.url, "VERDIFAX_API_KEY": memberKey}))
	must(t, err)
	if grants.GrantedTools != nil {
		t.Fatalf("no header gave grants %v, want no list", grants.GrantedTools)
	}
	session := connect(t, cfg, grants, "c", "1")
	for _, name := range dMcpMemberTools() {
		before := len(api.all())
		res := call(t, session, name, dMcpArgs(name))
		if res.IsError && strings.Contains(textOf(res), "did not grant") {
			t.Errorf("%s was refused for a list the server never reported: %s", name, textOf(res))
		}
		if len(api.all()) == before {
			t.Errorf("%s sent no request: %s", name, textOf(res))
		}
	}
}

// D-connector-07: a header naming only account_stop (not a connector tool)
// gives an empty grant list, and every member-key tool is refused before
// any request is sent.
func TestCaseD_Connector07_OnlyAccountStopGrantsNoConnectorTool(t *testing.T) {
	api := startAPI(t, func(e recorded) *answer {
		return keyCheck(e, map[string]string{"X-Verdifax-Allowed-Tools": "account_stop"})
	})
	cfg, grants, err := Prepare(context.Background(), envOf(map[string]string{"VERDIFAX_BASE_URL": api.url, "VERDIFAX_API_KEY": memberKey}))
	must(t, err)
	if grants.GrantedTools == nil || len(grants.GrantedTools) != 0 {
		t.Fatalf("grants %#v, want an empty list", grants.GrantedTools)
	}
	session := connect(t, cfg, grants, "c", "1")
	before := len(api.all())
	for _, name := range dMcpMemberTools() {
		if msg := errorText(t, call(t, session, name, dMcpArgs(name))); !strings.Contains(msg, "did not grant "+name) {
			t.Errorf("%s: %s", name, msg)
		}
	}
	if after := len(api.all()); after != before {
		t.Fatalf("%d request(s) sent after the refusals", after-before)
	}
}

// D-connector-09: the tools that use no member key (verify_record,
// verify_feed, read_feed, list_pending_signoffs, prepare_signoff) are not
// blocked by a grant list that lacks them.
func TestCaseD_Connector09_NonMemberToolsAreNotBlockedByTheList(t *testing.T) {
	api := startAPI(t, func(e recorded) *answer {
		if a := keyCheck(e, nil); a != nil {
			return a
		}
		return &answer{status: 200, body: map[string]any{"events": []any{}, "next_after": 0, "head": nil}}
	})
	dir := makeWorkdir(t)
	v := makeVerifier(t)
	grants := Grants{GrantedTools: []string{"get_record"}}
	session := connect(t, &Config{BaseURL: api.url, APIKey: memberKey, FeedKey: feedKey, Workdir: dir, VerifierPath: v.path}, grants, "c", "1")
	for _, name := range []string{"verify_record", "verify_feed", "read_feed", "list_pending_signoffs", "prepare_signoff"} {
		if uses := contract.Implementation.Uses[name]; uses == "api_key" {
			t.Fatalf("%s is listed as a member-key tool", name)
		}
		if res := call(t, session, name, dMcpArgs(name)); res.IsError && strings.Contains(textOf(res), "did not grant") {
			t.Errorf("%s was refused for the grant list: %s", name, textOf(res))
		}
	}
	if msg := errorText(t, call(t, session, "list_records", map[string]any{})); !strings.Contains(msg, "did not grant list_records") {
		t.Fatalf("a member-key tool outside the list: %s", msg)
	}
}

// D-connector-13: the clientInfo name and version are cleaned before they
// are sealed: characters that are not printable ASCII removed, clipped to
// 128 bytes, edge spaces trimmed, and an empty value not sent.
func TestCaseD_Connector13_ClientInfoIsCleaned(t *testing.T) {
	max := contract.Implementation.Seal.DeclaredClientMaxBytes
	if max != 128 {
		t.Fatalf("the contract's limit is %d bytes, the docs say 128", max)
	}
	for name, b := range map[string]struct{ in, want string }{
		"non-ASCII removed":     {"Cläude — Code", "Clude  Code"},
		"control removed":       {"Claude\x00\x1b[31mCode\x7f", "Claude[31mCode"},
		"clipped to 128 bytes":  {strings.Repeat("a", 200), strings.Repeat("a", 128)},
		"edge spaces trimmed":   {"   Claude Code  ", "Claude Code"},
		"empty":                 {"", ""},
		"only removed letters":  {"éé", ""},
		"zero-width removed":    {"Clau​de", "Claude"},
		"clip, then trim space": {strings.Repeat("a", 127) + " b", strings.Repeat("a", 127)},
	} {
		got := declaredClient(b.in, b.in)
		if got["name"] != b.want || got["version"] != b.want {
			t.Errorf("%s: %q gave name %q version %q, want %q", name, b.in, got["name"], got["version"], b.want)
		}
	}
	body := sealBody(claimArgs, declaredClient("", "é"))
	raw, _ := json.Marshal(body)
	if strings.Contains(string(raw), "client_name") || strings.Contains(string(raw), "client_version") {
		t.Fatalf("an empty client value was sent: %s", raw)
	}
	// End to end: the name a client declares reaches /execute cleaned.
	var sent string
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/execute" {
			sent = e.body
			return &answer{status: 200, body: map[string]any{"ok": true, "run_id": 42, "record_hash": strings.Repeat("9", 64)}}
		}
		return keyCheck(e, nil)
	})
	session := connect(t, &Config{BaseURL: api.url, APIKey: memberKey}, Grants{}, "  Claude Code\x07 ", "2.9.0​")
	out := structured(t, call(t, session, "seal_decision", claimArgs))
	if dc := out["declared_client"].(map[string]any); dc["name"] != "ClaudeCode" || dc["version"] != "2.9.0" {
		t.Fatalf("declared client %v", dc)
	}
	if !strings.Contains(sent, `"client_name":"ClaudeCode"`) || !strings.Contains(sent, `"client_version":"2.9.0"`) {
		t.Fatalf("sent %s", sent)
	}
}

// D-connector-23: seal_decision with a data_use the server refuses (no
// basis; the connector's schema does not require one) comes back as a
// plain tool error carrying the server's 400, and nothing is sealed. A
// data_use the schema refuses is refused before any request.
func TestCaseD_Connector23_MalformedDataUseIsAPlainToolError(t *testing.T) {
	// The server's text for this case (internal/api/policy_gate.go
	// checkDataUse, wrapped by errPolicyContext).
	const serverText = `policy_context: data_use.basis "" is not a code of the form ^[a-z0-9][a-z0-9._:-]{0,63}$`
	executes := 0
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/execute" {
			executes++
			return &answer{status: 400, body: map[string]any{"ok": false, "error": serverText}}
		}
		return keyCheck(e, nil)
	})
	session := connect(t, &Config{BaseURL: api.url, APIKey: memberKey}, Grants{}, "c", "1")
	args := map[string]any{"policy_context": map[string]any{"data_use": map[string]any{"purpose": "claims-review"}}}
	for k, v := range claimArgs {
		args[k] = v
	}
	res := call(t, session, "seal_decision", args)
	msg := errorText(t, res)
	if !strings.Contains(msg, "HTTP 400") || !strings.Contains(msg, "data_use.basis") {
		t.Fatalf("server refusal: %s", msg)
	}
	if res.StructuredContent != nil {
		t.Fatalf("a refused request returned a sealed result: %v", res.StructuredContent)
	}
	before := executes
	args["policy_context"] = map[string]any{"data_use": map[string]any{"purpose": "Claims Review", "basis": "contract"}}
	if msg := errorText(t, call(t, session, "seal_decision", args)); !strings.HasPrefix(msg, "Refused:") {
		t.Fatalf("schema refusal: %s", msg)
	}
	if executes != before {
		t.Fatal("a data_use the schema refuses reached /execute")
	}
}

// D-connector-24: seal_decision while the account is stopped: the server's
// 422 with the stop's sealed deny receipt (fired rule account_stop, code
// ACCOUNT_STOPPED) comes back as a sealed refusal, not a tool error.
func TestCaseD_Connector24_StoppedAccountIsASealedRefusal(t *testing.T) {
	denyHash := strings.Repeat("4", 64)
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/execute" {
			return &answer{status: 422, body: map[string]any{"ok": false, "error_stage": "PEPG", "run_id": 77, "record_hash": denyHash,
				"error":        "pepg: deny (ACCOUNT_STOPPED)",
				"deny_receipt": map[string]any{"version": "vfa.deny_receipt.v1", "fired_rule_id": "account_stop", "decision_reason_code": "ACCOUNT_STOPPED", "hash": denyHash}}}
		}
		return keyCheck(e, nil)
	})
	session := connect(t, &Config{BaseURL: api.url, APIKey: memberKey}, Grants{}, "c", "1")
	res := call(t, session, "seal_decision", claimArgs)
	out := structured(t, res)
	if out["sealed"] != true || out["outcome"] != "not_completed" || out["http_status"] != float64(422) || out["run_id"] != float64(77) || out["record_hash"] != denyHash {
		t.Fatalf("%v", out)
	}
	deny := out["answer"].(map[string]any)["deny_receipt"].(map[string]any)
	if deny["decision_reason_code"] != "ACCOUNT_STOPPED" || deny["fired_rule_id"] != "account_stop" {
		t.Fatalf("deny receipt %v", deny)
	}
}
