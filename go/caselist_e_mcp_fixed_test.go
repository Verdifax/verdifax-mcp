package verdifaxmcp

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Case list E, group e_mcp: Go tests for findings of the test phase that
// are now fixed, or whose case-list row was corrected to the documented
// answer. They run by default.

// E-mcp-get-07 (unreachable half): an API that cannot be reached comes back
// as a tool error that starts "The Verdifax API ...", worded as
// seal_decision words it.
func TestCaseE_McpGet07_UnreachableAPIIsNamed(t *testing.T) {
	gone := httptest.NewServer(http.NotFoundHandler())
	url := gone.URL
	gone.Close()
	s := testConnect(t, &Config{BaseURL: url, APIKey: memberKey})
	if msg := errorText(t, call(t, s, "get_record", map[string]any{"run_id": 2})); msg != "The Verdifax API at "+url+" could not be reached" {
		t.Fatalf("unreachable: %s", msg)
	}
}

// E-mcp-get-08: a get_record answer larger than 4 MiB is refused.
func TestCaseE_McpGet08_AnswerOverFourMiBIsRefused(t *testing.T) {
	big := `{"kind":"bundle","pad":"` + strings.Repeat("a", contract.Implementation.Limits.MaxAnswerBytes) + `"}`
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/runs/3/artifacts" {
			return &answer{status: 200, body: big}
		}
		return keyCheck(e, nil)
	})
	session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
	if msg := errorText(t, call(t, session, "get_record", map[string]any{"run_id": 3})); msg != "The Verdifax API's answer is larger than this server accepts" {
		t.Fatalf("an answer of %d bytes: %s", len(big), msg)
	}
}

// E-mcp-seal-09 (case-list correction): a 422 answer with no record_hash
// is the contract's ordinary answer with sealed false and outcome
// not_completed ("the answer carries the receipt when one was sealed"),
// keeping the run id and the server's answer.
func TestCaseE_McpSeal09_RefusalWithoutRecordHashIsAnUnsealedAnswer(t *testing.T) {
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/execute" {
			return &answer{status: 422, body: map[string]any{"ok": false, "error": "policy refused", "run_id": 5}}
		}
		return nil
	})
	session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
	out := structured(t, call(t, session, "seal_decision", sealArgs))
	if out["sealed"] != false || out["outcome"] != "not_completed" || out["record_hash"] != nil || out["run_id"] != float64(5) ||
		out["answer"].(map[string]any)["error"] != "policy refused" {
		t.Fatalf("%v", out)
	}
}

// E-mcp-seal-12: a 200 answer that names no run is a tool error. The
// server's /execute answer carries no outcome field, so an answer without
// one is still a run result (the outcome half is a case-list correction).
func TestCaseE_McpSeal12_AnswerWithoutRunIDIsAToolError(t *testing.T) {
	for _, body := range []map[string]any{{"ok": true, "record_hash": strings.Repeat("9", 64)}, {"ok": true}, {"ok": true, "run_id": 0, "record_hash": strings.Repeat("9", 64)}} {
		api := startAPI(t, func(e recorded) *answer {
			if e.path == "/execute" {
				return &answer{status: 200, body: body}
			}
			return nil
		})
		session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
		if msg := errorText(t, call(t, session, "seal_decision", sealArgs)); msg != "The Verdifax API did not answer with a run result" {
			t.Fatalf("%v: %s", body, msg)
		}
	}
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/execute" {
			return &answer{status: 200, body: map[string]any{"ok": true, "run_id": 42, "record_hash": strings.Repeat("9", 64)}}
		}
		return nil
	})
	session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
	out := structured(t, call(t, session, "seal_decision", sealArgs))
	if out["sealed"] != true || out["outcome"] != "completed" || out["run_id"] != float64(42) {
		t.Fatalf("no outcome field: %v", out)
	}
}

// E-mcp-seal-32: a 200 answer whose outcome is halted keeps that outcome in
// the answer, and the tool's own outcome is not_completed, not completed.
func TestCaseE_McpSeal32_HaltedAnswerIsNotCompleted(t *testing.T) {
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/execute" {
			return &answer{status: 200, body: map[string]any{"ok": true, "run_id": 77, "record_hash": strings.Repeat("7", 64), "outcome": "halted"}}
		}
		return nil
	})
	session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
	out := structured(t, call(t, session, "seal_decision", sealArgs))
	if out["outcome"] != "not_completed" || out["answer"].(map[string]any)["outcome"] != "halted" || out["sealed"] != true || out["run_id"] != float64(77) {
		t.Fatalf("%v", out)
	}
}

// E-mcp-vrec-17: a verifier that prints more than 8 MiB is killed, not left
// to run to its end.
func TestCaseE_McpVrec17_OverflowingVerifierIsKilled(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "still-running")
	script := writeScript(t, "/usr/bin/head -c 9437184 /dev/zero\nsleep 3\n: > "+marker+"\n")
	start := time.Now()
	_, _, _, err := runProgram(t.Context(), script, nil)
	if err == nil || !strings.Contains(err.Error(), "printed more than this server accepts") {
		t.Fatal(err)
	}
	time.Sleep(3500*time.Millisecond - time.Since(start))
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatalf("the verifier ran to its end after the limit (%s)", time.Since(start).Round(time.Second))
	}
}

// E-mcp-pol-08 and E-mcp-par-13, Go half (case-list correction): a policy
// file that is not UTF-8 is refused with the Go SDK's message and nothing
// is sent. The rows said Go replaces the bad bytes and sends.
func TestCaseE_McpPol08_NonUTF8PolicyIsRefused(t *testing.T) {
	var docs []string
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/policies/test" {
			docs = append(docs, e.body)
			return &answer{status: 200, body: map[string]any{"ok": true, "sealed": false, "outcome": "allow", "fired_rule_id": "r", "reason_code": "OK"}}
		}
		return keyCheck(e, nil)
	})
	dir := makeWorkdir(t)
	must(t, os.WriteFile(filepath.Join(dir, "latin1.json"), []byte{'{', '"', 0xe9, '"', ':', '1', '}'}, 0o644))
	session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey, Workdir: dir})
	msg := errorText(t, call(t, session, "test_policy", map[string]any{"inputs": map[string]any{}, "document_path": "latin1.json"}))
	if msg != "verdifax: document is not valid UTF-8, so it could not be sent unchanged" || len(docs) != 0 {
		t.Fatalf("%d sent: %s", len(docs), msg)
	}
}

// E-mcp-par-08, Go half (case-list correction): Go reads --port with
// strconv.Atoi, which takes a leading sign, so "+80" is port 80, as in
// Python and TypeScript; " 80", "8_0", "0x50" and "8e1" are refused.
func TestCaseE_McpPar08_PortTexts(t *testing.T) {
	if a, err := ParseArgs([]string{"--http", "--port", "+80"}); err != nil || a.Port != 80 {
		t.Errorf("--port +80: %v %v", a.Port, err)
	}
	for _, p := range []string{" 80", "8_0", "0x50", "8e1"} {
		if a, err := ParseArgs([]string{"--http", "--port", p}); err == nil || err.Error() != "--port must be 1 to 65535" {
			t.Errorf("--port %q: %d %v", p, a.Port, err)
		}
	}
}
