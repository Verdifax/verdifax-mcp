package verdifaxmcp

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// Case list E, group e_mcp: the Go server's half of every MCP connector row
// that had no test. Each test names its case IDs. No test reaches
// api.verdifax.com: every answer comes from a local stand-in.
//
// Rows fixed in the batch, with their regression tests elsewhere in this
// package:
// E-mcp-grant-04: security_test.go TestCaseE_McpGrant04_GrantsLineNamesOnlyMemberKeyTools
// E-mcp-clean-12: security_test.go TestCaseE_McpClean12_KeysThatCleanAlikeAreRefused
// E-mcp-vrec-23: tools_test.go TestCaseE_McpVrec23_ReplacedVerifierNamesTheNewVersion
// E-mcp-seal-30: tools_test.go TestCaseD_Connector20_NonCanonicalJSONSignedRecordVerifies and
// TestCaseE_McpSeal30_ServerSealedBundlesPassTheVerifier (end to end, needs a real server's bundles)

// ---- helpers ----

func schemaRefusal(t *testing.T, res *mcp.CallToolResult) bool {
	t.Helper()
	if !res.IsError {
		return false
	}
	var out map[string]string
	if json.Unmarshal([]byte(textOf(res)), &out) != nil {
		return false
	}
	return strings.HasPrefix(out["error"], "Refused: ") && !strings.Contains(out["error"], "did not grant") && !strings.Contains(out["error"], "not a JSON object")
}

func mergeArgs(base map[string]any, extra map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range base {
		out[k] = v
	}
	for k, v := range extra {
		out[k] = v
	}
	return out
}

func writeScript(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "verdifax-verify")
	must(t, os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o755))
	return path
}

func sealAPI(t *testing.T) *fakeAPI {
	return startAPI(t, func(e recorded) *answer {
		if e.path == "/execute" {
			return &answer{status: 200, body: map[string]any{"ok": true, "run_id": 1, "record_hash": strings.Repeat("9", 64)}}
		}
		return keyCheck(e, nil)
	})
}

func executeBodies(api *fakeAPI) []string {
	var out []string
	for _, r := range api.all() {
		if r.path == "/execute" {
			out = append(out, r.body)
		}
	}
	return out
}

func childEnv(extra ...string) []string {
	var out []string
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(strings.ToUpper(kv), "VERDIFAX_") {
			out = append(out, kv)
		}
	}
	return append(out, extra...)
}

func buildServerBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "verdifax-mcp")
	cmd := exec.Command("go", "build", "-o", bin, "./cmd/verdifax-mcp")
	cmd.Env = append(os.Environ(), "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	return bin
}

func runBinary(t *testing.T, bin string, env []string, args ...string) (int, string, string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = env
	cmd.Stdin = strings.NewReader("")
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	code := 0
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	return code, stdout.String(), stderr.String()
}

// ---- Startup and configuration ----

func TestCaseE_McpStart_RefusedEnvironment(t *testing.T) {
	t.Run("E-mcp-start-02", func(t *testing.T) {
		_, err := LoadConfig(envOf(map[string]string{"VERDIFAX_APPROVER_KEY_FILE": "/tmp/approver.key"}))
		if !isStartup(err, `^VERDIFAX_APPROVER_KEY_FILE is set\. This server never loads an approver key\.`) {
			t.Fatal(err)
		}
	})
	t.Run("E-mcp-start-04", func(t *testing.T) {
		// The variables are checked in sorted order, so the first one in
		// sorted order is the one the refusal names.
		_, err := LoadConfig(envOf(map[string]string{"VERDIFAX_OWNER_KEY": "x", "VERDIFAX_APPROVER_KEY_FILE": "y"}))
		if !isStartup(err, `^VERDIFAX_APPROVER_KEY_FILE is set`) {
			t.Fatal(err)
		}
		_, err = LoadConfig(envOf(map[string]string{"VERDIFAX_OWNER_KEY": "x", "VERDIFAX_APPROVER_KEY_FILE": "y", "VERDIFAX_APPROVER_KEY": "z"}))
		if !isStartup(err, `^VERDIFAX_APPROVER_KEY is set`) {
			t.Fatal(err)
		}
	})
	t.Run("E-mcp-start-05", func(t *testing.T) {
		cfg, err := LoadConfig(envOf(map[string]string{"VERDIFAX_OWNER_KEY": "   ", "VERDIFAX_APPROVER_KEY": "\t", "VERDIFAX_APPROVER_KEY_FILE": " "}))
		must(t, err)
		if cfg.BaseURL != DefaultBaseURL {
			t.Fatal(cfg.BaseURL)
		}
	})
}

func TestCaseE_McpStart_KeyChecks(t *testing.T) {
	t.Run("E-mcp-start-10", func(t *testing.T) {
		api := startAPI(t, func(e recorded) *answer { return keyCheck(e, nil) })
		_, _, err := Prepare(context.Background(), envOf(map[string]string{"VERDIFAX_BASE_URL": api.url, "VERDIFAX_API_KEY": memberKey, "VERDIFAX_FEED_KEY": memberKey}))
		if !isStartup(err, "hold the same key") {
			t.Fatal(err)
		}
		if len(api.all()) != 0 {
			t.Fatal("a request was sent before the refusal")
		}
	})
	t.Run("E-mcp-start-11", func(t *testing.T) {
		for status, msg := range map[int]string{401: "key revoked", 500: "boom"} {
			api := startAPI(t, func(e recorded) *answer {
				return &answer{status: status, body: map[string]any{"ok": false, "error": msg}}
			})
			_, _, err := Prepare(context.Background(), envOf(map[string]string{"VERDIFAX_BASE_URL": api.url, "VERDIFAX_API_KEY": memberKey}))
			want := fmt.Sprintf(`^The Verdifax API refused VERDIFAX_API_KEY \(HTTP %d\): %s$`, status, msg)
			if !isStartup(err, want) {
				t.Fatalf("%d: %v", status, err)
			}
		}
	})
	t.Run("E-mcp-start-12", func(t *testing.T) {
		gone := httptest.NewServer(http.NotFoundHandler())
		url := gone.URL
		gone.Close()
		_, _, err := Prepare(context.Background(), envOf(map[string]string{"VERDIFAX_BASE_URL": url, "VERDIFAX_API_KEY": memberKey}))
		if !isStartup(err, `^VERDIFAX_API_KEY could not be checked: The Verdifax API at .* could not be reached$`) {
			t.Fatal(err)
		}
		// A server slower than the time allowed: the deadline here stands in
		// for the 15 second limit the check sets itself.
		slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}))
		defer slow.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		_, _, err = Prepare(ctx, envOf(map[string]string{"VERDIFAX_BASE_URL": slow.URL, "VERDIFAX_API_KEY": memberKey}))
		if !isStartup(err, "could not be reached") {
			t.Fatal(err)
		}
	})
	t.Run("E-mcp-start-13", func(t *testing.T) {
		// Also E-mcp-par-06, Go half: "refused (HTTP 3xx)".
		api := startAPI(t, func(e recorded) *answer {
			if e.path == "/stats" {
				return &answer{status: 302, body: map[string]any{}, headers: map[string]string{"Location": "/elsewhere"}}
			}
			return &answer{status: 200, body: map[string]any{"ok": true}}
		})
		_, _, err := Prepare(context.Background(), envOf(map[string]string{"VERDIFAX_BASE_URL": api.url, "VERDIFAX_API_KEY": memberKey}))
		if !isStartup(err, `^The Verdifax API refused VERDIFAX_API_KEY \(HTTP 302\)`) {
			t.Fatal(err)
		}
		for _, r := range api.all() {
			if r.path != "/stats" {
				t.Fatalf("the redirect was followed to %s", r.path)
			}
		}
	})
	t.Run("E-mcp-start-14", func(t *testing.T) {
		big := `{"ok":true,"pad":"` + strings.Repeat("a", contract.Implementation.Limits.MaxAnswerBytes) + `"}`
		api := startAPI(t, func(e recorded) *answer { return &answer{status: 200, body: big} })
		_, _, err := Prepare(context.Background(), envOf(map[string]string{"VERDIFAX_BASE_URL": api.url, "VERDIFAX_API_KEY": memberKey}))
		if !isStartup(err, "answer is larger than this server accepts") {
			t.Fatal(err)
		}
	})
	t.Run("E-mcp-start-21", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Add("X-Verdifax-Allowed-Tools", "get_record")
			w.Header().Add("X-Verdifax-Allowed-Tools", "list_records, seal_decision")
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"ok":true}`)
		}))
		defer srv.Close()
		_, grants, err := Prepare(context.Background(), envOf(map[string]string{"VERDIFAX_BASE_URL": srv.URL, "VERDIFAX_API_KEY": memberKey}))
		must(t, err)
		if !reflect.DeepEqual(grants.GrantedTools, []string{"get_record", "list_records", "seal_decision"}) {
			t.Fatal(grants.GrantedTools)
		}
	})
}

func TestCaseE_McpStart16_FeedKeyOnly(t *testing.T) {
	// E-mcp-start-16
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/signals" {
			return &answer{status: 200, body: map[string]any{"events": []any{}, "next_after": 0, "head": testHead}}
		}
		return keyCheck(e, nil)
	})
	cfg, grants, err := Prepare(context.Background(), envOf(map[string]string{"VERDIFAX_BASE_URL": api.url, "VERDIFAX_FEED_KEY": feedKey}))
	must(t, err)
	var checks []string
	for _, r := range api.all() {
		checks = append(checks, r.key)
	}
	if !reflect.DeepEqual(checks, []string{feedKey}) {
		t.Fatalf("checks made with %v", checks)
	}
	session := connect(t, cfg, grants, "c", "1")
	structured(t, call(t, session, "read_feed", map[string]any{}))
	structured(t, call(t, session, "list_pending_signoffs", map[string]any{}))
	for _, name := range []string{"get_record", "get_signoffs"} {
		if msg := errorText(t, call(t, session, name, map[string]any{"run_id": 1})); !strings.Contains(msg, "VERDIFAX_API_KEY is not set") {
			t.Fatal(msg)
		}
	}
	if msg := errorText(t, call(t, session, "list_records", map[string]any{})); !strings.Contains(msg, "VERDIFAX_API_KEY is not set") {
		t.Fatal(msg)
	}
	if msg := errorText(t, call(t, session, "seal_decision", sealArgs)); !strings.Contains(msg, "VERDIFAX_API_KEY is not set") {
		t.Fatal(msg)
	}
}

func TestCaseE_McpStart_RequestKeyFile(t *testing.T) {
	dir := t.TempDir()
	raw := []byte(strings.Repeat("\x05", 32))
	write := func(name string, content []byte) string {
		path := filepath.Join(dir, name)
		must(t, os.WriteFile(path, content, 0o600))
		must(t, os.Chmod(path, 0o600))
		return path
	}
	good := write("good.key", raw)
	t.Run("E-mcp-start-22", func(t *testing.T) {
		if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_REQUEST_KEY_FILE": good})); !isStartup(err, "VERDIFAX_REQUEST_KEY_FILE is set but VERDIFAX_API_KEY is not") {
			t.Fatal(err)
		}
	})
	t.Run("E-mcp-start-23", func(t *testing.T) {
		if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_API_KEY": memberKey, "VERDIFAX_REQUEST_KEY_FILE": "keys/good.key"})); !isStartup(err, "absolute path") {
			t.Fatal(err)
		}
	})
	t.Run("E-mcp-start-24", func(t *testing.T) {
		for path, pattern := range map[string]string{filepath.Join(dir, "missing.key"): "cannot be read", dir: "not a regular file", "/dev/null": "not a regular file"} {
			if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_API_KEY": memberKey, "VERDIFAX_REQUEST_KEY_FILE": path})); !isStartup(err, pattern) {
				t.Fatalf("%s: %v", path, err)
			}
		}
	})
	t.Run("E-mcp-start-26", func(t *testing.T) {
		big := write("big.key", append([]byte(hex.EncodeToString(raw)), bytes.Repeat([]byte(" "), 1025-64)...))
		if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_API_KEY": memberKey, "VERDIFAX_REQUEST_KEY_FILE": big})); !isStartup(err, "too large") {
			t.Fatal(err)
		}
		edge := write("edge.key", append([]byte(hex.EncodeToString(raw)), bytes.Repeat([]byte(" "), 1024-64)...))
		if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_API_KEY": memberKey, "VERDIFAX_REQUEST_KEY_FILE": edge})); err != nil {
			t.Fatalf("1024 bytes: %v", err)
		}
	})
	t.Run("E-mcp-start-28", func(t *testing.T) {
		upper := write("upper.key", []byte(strings.ToUpper(hex.EncodeToString(raw))))
		cfg, err := LoadConfig(envOf(map[string]string{"VERDIFAX_API_KEY": memberKey, "VERDIFAX_REQUEST_KEY_FILE": upper}))
		must(t, err)
		if !bytes.Equal(cfg.RequestKey, raw) {
			t.Fatal("wrong key")
		}
		r := NewRedactor(cfg.Secrets())
		for _, form := range []string{hex.EncodeToString(raw), strings.ToUpper(hex.EncodeToString(raw))} {
			if got := r.Text("k=" + form); got != "k=[redacted]" {
				t.Fatalf("%s came back as %s", form, got)
			}
		}
	})
	t.Run("E-mcp-start-29", func(t *testing.T) {
		for name, content := range map[string][]byte{
			"short.key":  bytes.Repeat([]byte{1}, 31),
			"long.key":   bytes.Repeat([]byte{1}, 33),
			"hex63.key":  []byte(strings.Repeat("a", 63)),
			"b64-31.key": []byte(base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{1}, 31))),
			"pem.key":    []byte("-----BEGIN PRIVATE KEY-----\nMC4CAQAwBQYDK2VwBCIEI\n-----END PRIVATE KEY-----\n"),
			"empty.key":  {},
		} {
			path := write(name, content)
			if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_API_KEY": memberKey, "VERDIFAX_REQUEST_KEY_FILE": path})); !isStartup(err, "32-byte private key") {
				t.Fatalf("%s: %v", name, err)
			}
		}
	})
	t.Run("E-mcp-start-30", func(t *testing.T) {
		// Needs Windows: runtime.GOOS cannot be changed in a test. On
		// Windows this asserts the refusal; elsewhere it asserts that the
		// permission check runs instead.
		_, err := LoadRequestKey(good)
		if runtime.GOOS == "windows" {
			if !isStartup(err, "supported on Linux and macOS") {
				t.Fatal(err)
			}
			return
		}
		must(t, err)
	})
}

func TestCaseE_McpStart_BaseURLAndPaths(t *testing.T) {
	t.Run("E-mcp-start-31", func(t *testing.T) {
		cfg, err := LoadConfig(envOf(map[string]string{}))
		must(t, err)
		if cfg.BaseURL != "https://api.verdifax.com" || DefaultBaseURL != "https://api.verdifax.com" {
			t.Fatal(cfg.BaseURL)
		}
	})
	t.Run("E-mcp-start-32", func(t *testing.T) {
		cfg, err := LoadConfig(envOf(map[string]string{"VERDIFAX_API_URL": "http://127.0.0.1:7000/"}))
		must(t, err)
		if cfg.BaseURL != "http://127.0.0.1:7000" {
			t.Fatal(cfg.BaseURL)
		}
	})
	t.Run("E-mcp-start-35", func(t *testing.T) {
		for _, u := range []string{"https://api.example.com/?a=1", "https://api.example.com/#x"} {
			if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_BASE_URL": u})); !isStartup(err, "query or fragment") {
				t.Fatalf("%s: %v", u, err)
			}
		}
	})
	t.Run("E-mcp-start-36", func(t *testing.T) {
		if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_BASE_URL": "ftp://api.example.com"})); !isStartup(err, "must use https") {
			t.Fatal(err)
		}
	})
	t.Run("E-mcp-start-37", func(t *testing.T) {
		for _, u := range []string{"api.verdifax.com", "not a url", "https://", "://x"} {
			if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_BASE_URL": u})); !isStartup(err, "is not a URL") {
				t.Fatalf("%s: %v", u, err)
			}
		}
	})
	t.Run("E-mcp-start-40", func(t *testing.T) {
		real, err := filepath.EvalSymlinks(t.TempDir())
		must(t, err)
		file := filepath.Join(real, "file.txt")
		must(t, os.WriteFile(file, []byte("x"), 0o644))
		for dir, pattern := range map[string]string{"relative/dir": "absolute path", filepath.Join(real, "missing"): "does not exist", file: "not a folder"} {
			if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_MCP_WORKDIR": dir})); !isStartup(err, pattern) {
				t.Fatalf("%s: %v", dir, err)
			}
		}
		link := filepath.Join(t.TempDir(), "link")
		must(t, os.Symlink(real, link))
		cfg, err := LoadConfig(envOf(map[string]string{"VERDIFAX_MCP_WORKDIR": link}))
		must(t, err)
		if cfg.Workdir != real {
			t.Fatalf("workdir %s, want %s", cfg.Workdir, real)
		}
	})
	t.Run("E-mcp-start-41", func(t *testing.T) {
		if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_VERIFY_PATH": "bin/verdifax-verify"})); !isStartup(err, "VERDIFAX_VERIFY_PATH must be an absolute path") {
			t.Fatal(err)
		}
	})
	t.Run("E-mcp-start-42", func(t *testing.T) {
		if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_MCP_HTTP_TOKEN": strings.Repeat("t", 31)})); !isStartup(err, "at least 32 characters") {
			t.Fatal(err)
		}
		cfg, err := LoadConfig(envOf(map[string]string{"VERDIFAX_MCP_HTTP_TOKEN": strings.Repeat("t", 32)}))
		must(t, err)
		if cfg.HTTPToken != strings.Repeat("t", 32) {
			t.Fatal("token not kept")
		}
	})
}

func TestCaseE_McpStart_Arguments(t *testing.T) {
	t.Run("E-mcp-start-46", func(t *testing.T) {
		for _, p := range []string{"0", "65536", "abc", "-1"} {
			if _, err := ParseArgs([]string{"--http", "--port", p}); !isStartup(err, "--port must be 1 to 65535") {
				t.Fatalf("%s: %v", p, err)
			}
		}
		for _, p := range []string{"1", "65535"} {
			a, err := ParseArgs([]string{"--http", "--port", p})
			must(t, err)
			if strconv.Itoa(a.Port) != p {
				t.Fatal(a.Port)
			}
		}
	})
	t.Run("E-mcp-start-47", func(t *testing.T) {
		for _, argv := range [][]string{{"--host", "127.0.0.1"}, {"--port", "9000"}} {
			if _, err := ParseArgs(argv); !isStartup(err, "apply only with --http") {
				t.Fatalf("%v: %v", argv, err)
			}
		}
	})
}

func TestCaseE_McpStart_TheBuiltCommand(t *testing.T) {
	bin := buildServerBinary(t)
	t.Run("E-mcp-start-43", func(t *testing.T) {
		code, out, _ := runBinary(t, bin, childEnv(), "--version")
		if code != 0 || out != "verdifax-mcp 0.1.0 (go)\n" {
			t.Fatalf("exit %d, %q", code, out)
		}
	})
	t.Run("E-mcp-start-44", func(t *testing.T) {
		for _, flag := range []string{"--help", "-h"} {
			code, out, _ := runBinary(t, bin, childEnv(), flag)
			if code != 0 || !strings.HasPrefix(out, "usage: verdifax-mcp") {
				t.Fatalf("%s: exit %d, %q", flag, code, out)
			}
		}
	})
	t.Run("E-mcp-start-45", func(t *testing.T) {
		code, _, errOut := runBinary(t, bin, childEnv(), "--nope")
		if code != 1 || !strings.HasPrefix(errOut, "verdifax-mcp: unknown argument --nope") {
			t.Fatalf("exit %d, %q", code, errOut)
		}
	})
	t.Run("E-mcp-start-48", func(t *testing.T) {
		code, out, errOut := runBinary(t, bin, childEnv("VERDIFAX_OWNER_KEY=anything"))
		if code != 1 || out != "" || !strings.HasPrefix(errOut, "verdifax-mcp: VERDIFAX_OWNER_KEY is set.") {
			t.Fatalf("exit %d, %q %q", code, out, errOut)
		}
		code, _, errOut = runBinary(t, bin, childEnv(), "--port", "0")
		if code != 1 || !strings.HasPrefix(errOut, "verdifax-mcp: --port must be 1 to 65535") {
			t.Fatalf("exit %d, %q", code, errOut)
		}
	})
	t.Run("E-mcp-par-09", func(t *testing.T) {
		// Go half: a host beyond this machine with no token is refused
		// before any "listening" line.
		code, _, errOut := runBinary(t, bin, childEnv(), "--http", "--host", "0.0.0.0", "--port", "18765")
		if code != 1 || strings.Contains(errOut, "listening") || !strings.Contains(errOut, "verdifax-mcp: HTTP mode beyond this machine needs VERDIFAX_MCP_HTTP_TOKEN") {
			t.Fatalf("exit %d, %q", code, errOut)
		}
	})
	t.Run("E-mcp-http-09", func(t *testing.T) {
		cmd := exec.Command(bin, "--http", "--host", "::1")
		cmd.Env = childEnv()
		stderr, err := cmd.StderrPipe()
		must(t, err)
		must(t, cmd.Start())
		defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
		lines := make(chan string, 8)
		go func() {
			s := bufio.NewScanner(stderr)
			for s.Scan() {
				lines <- s.Text()
			}
			close(lines)
		}()
		deadline := time.After(20 * time.Second)
		for {
			select {
			case line, ok := <-lines:
				if !ok {
					t.Fatal("no listening line")
				}
				if strings.Contains(line, "listening") {
					if line != "verdifax-mcp: listening on http://[::1]:8765/mcp" {
						t.Fatalf("%q", line)
					}
					return
				}
			case <-deadline:
				t.Fatal("timed out")
			}
		}
	})
}

// ---- Tool grants ----

func TestCaseE_McpGrant_ToolsOutsideTheMemberKey(t *testing.T) {
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/signals" {
			if e.key != feedKey {
				t.Errorf("feed read with %q", e.key)
			}
			return &answer{status: 200, body: map[string]any{"events": []any{}, "next_after": 0, "head": testHead}}
		}
		return keyCheck(e, nil)
	})
	grants := Grants{GrantedTools: []string{"get_record"}}
	t.Run("E-mcp-grant-05", func(t *testing.T) {
		session := connect(t, &Config{BaseURL: api.url, APIKey: memberKey, FeedKey: feedKey}, grants, "c", "1")
		structured(t, call(t, session, "read_feed", map[string]any{}))
		structured(t, call(t, session, "list_pending_signoffs", map[string]any{}))
	})
	prep := map[string]any{"kind": "record", "run_id": 3, "digest": strings.Repeat("1", 64), "decision": "approve"}
	t.Run("E-mcp-grant-06", func(t *testing.T) {
		before := len(api.all())
		session := connect(t, &Config{BaseURL: api.url, APIKey: memberKey}, grants, "c", "1")
		out := structured(t, call(t, session, "prepare_signoff", prep))
		if !strings.Contains(out["command"].(string), "client.sign_off(") || len(api.all()) != before {
			t.Fatalf("%v", out)
		}
	})
	t.Run("E-mcp-prep-11", func(t *testing.T) {
		session := connect(t, &Config{BaseURL: "http://127.0.0.1:9"}, grants, "c", "1")
		out := structured(t, call(t, session, "prepare_signoff", prep))
		if !strings.Contains(out["command"].(string), "client.sign_off(") {
			t.Fatalf("%v", out)
		}
	})
}

// ---- HTTP mode ----

func TestCaseE_McpHttp_Mode(t *testing.T) {
	token := strings.Repeat("k", 32)
	t.Run("E-mcp-http-03", func(t *testing.T) {
		handler, err := HTTPHandler(NewServer(baseConfig(), Grants{}), "0.0.0.0", token)
		must(t, err)
		srv := httptest.NewServer(handler)
		defer srv.Close()
		for _, auth := range []string{"", "Bearer wrong", "Basic " + token, token} {
			req, _ := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader("{}"))
			if auth != "" {
				req.Header.Set("Authorization", auth)
			}
			res, err := http.DefaultClient.Do(req)
			must(t, err)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusUnauthorized {
				t.Fatalf("%q: status %d", auth, res.StatusCode)
			}
		}
		client := mcp.NewClient(&mcp.Implementation{Name: "http", Version: "1"}, nil)
		session, err := client.Connect(context.Background(), &mcp.StreamableClientTransport{Endpoint: srv.URL + "/mcp", HTTPClient: &http.Client{Transport: bearer{token: token}}}, nil)
		must(t, err)
		defer session.Close()
		if _, err := session.ListTools(context.Background(), nil); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("E-mcp-http-06", func(t *testing.T) {
		handler, err := HTTPHandler(NewServer(baseConfig(), Grants{}), "127.0.0.1", "")
		must(t, err)
		srv := httptest.NewServer(handler)
		defer srv.Close()
		for _, p := range []string{"/", "/other", "/mcp/x", "/MCP"} {
			res, err := http.Post(srv.URL+p, "application/json", strings.NewReader("{}"))
			must(t, err)
			_ = res.Body.Close()
			if res.StatusCode != http.StatusNotFound {
				t.Fatalf("%s: %d", p, res.StatusCode)
			}
		}
	})
	t.Run("E-mcp-par-10", func(t *testing.T) {
		// Go half: wrong path, token set, no token sent: 404.
		handler, err := HTTPHandler(NewServer(baseConfig(), Grants{}), "127.0.0.1", token)
		must(t, err)
		srv := httptest.NewServer(handler)
		defer srv.Close()
		res, err := http.Get(srv.URL + "/other")
		must(t, err)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNotFound {
			t.Fatalf("%d", res.StatusCode)
		}
	})
	t.Run("E-mcp-http-07", func(t *testing.T) {
		handler, err := HTTPHandler(NewServer(baseConfig(), Grants{}), "127.0.0.1", "")
		must(t, err)
		srv := httptest.NewServer(handler)
		defer srv.Close()
		body := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"x","version":"1"}}}`
		req, _ := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader(body))
		req.Host = "evil.example.com"
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		res, err := http.DefaultClient.Do(req)
		must(t, err)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusForbidden {
			t.Fatalf("status %d", res.StatusCode)
		}
	})
	t.Run("E-mcp-par-11", func(t *testing.T) {
		// Go half: an unknown session is answered as the Go MCP SDK answers
		// it, 404 "session not found".
		handler, err := HTTPHandler(NewServer(baseConfig(), Grants{}), "127.0.0.1", "")
		must(t, err)
		srv := httptest.NewServer(handler)
		defer srv.Close()
		req, _ := http.NewRequest("POST", srv.URL+"/mcp", strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"tools/list"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		req.Header.Set("Mcp-Session-Id", "no-such-session")
		res, err := http.DefaultClient.Do(req)
		must(t, err)
		data, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNotFound || !strings.Contains(string(data), "session not found") {
			t.Fatalf("status %d %q", res.StatusCode, data)
		}
	})
}

// ---- Paths in the working folder ----

func TestCaseE_McpPath_WorkingFolder(t *testing.T) {
	session, dir, v := verifySession(t)
	t.Run("E-mcp-path-05", func(t *testing.T) {
		for _, p := range []string{`\records\bundle.json`, `\\server\share\x.json`, "C:records/bundle.json", "c:/x.json"} {
			if msg := errorText(t, call(t, session, "verify_record", map[string]any{"path": p})); !strings.Contains(msg, "must be a path relative to the working folder") {
				t.Fatalf("%s: %s", p, msg)
			}
		}
	})
	t.Run("E-mcp-path-06", func(t *testing.T) {
		for _, p := range []string{`a\..\..\x`, `records\..\..\etc\passwd`, `records/..\bundle.json`} {
			if msg := errorText(t, call(t, session, "verify_record", map[string]any{"path": p})); !strings.Contains(msg, "must not hold a .. segment") {
				t.Fatalf("%s: %s", p, msg)
			}
		}
	})
	if _, err := os.Stat(v.argsFile); err == nil {
		t.Fatal("the verifier ran for a refused path")
	}
	t.Run("E-mcp-path-08", func(t *testing.T) {
		must(t, os.Symlink(filepath.Join(dir, "records", "bundle.json"), filepath.Join(dir, "inside-link.json")))
		out := structured(t, call(t, session, "verify_record", map[string]any{"path": "inside-link.json"}))
		args := out["arguments"].([]any)
		if args[len(args)-1] != filepath.Join(dir, "records", "bundle.json") {
			t.Fatalf("%v", args)
		}
	})
	t.Run("E-mcp-path-12", func(t *testing.T) {
		s := testConnect(t, &Config{BaseURL: "http://127.0.0.1:9", VerifierPath: v.path})
		for _, c := range []struct {
			tool string
			args map[string]any
		}{
			{"verify_record", map[string]any{"path": "records/bundle.json"}},
			{"verify_feed", map[string]any{"path": "feed.json"}},
		} {
			if msg := errorText(t, call(t, s, c.tool, c.args)); msg != "VERDIFAX_MCP_WORKDIR is not set, so this server reads no files" {
				t.Fatalf("%s: %s", c.tool, msg)
			}
		}
		api := startAPI(t, func(e recorded) *answer { return keyCheck(e, nil) })
		s2 := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
		if msg := errorText(t, call(t, s2, "test_policy", map[string]any{"inputs": map[string]any{}, "document_path": "policy.json"})); msg != "VERDIFAX_MCP_WORKDIR is not set, so this server reads no files" {
			t.Fatal(msg)
		}
	})
	t.Run("E-mcp-path-13", func(t *testing.T) {
		long := strings.Repeat("a", 1024)
		res := call(t, session, "verify_record", map[string]any{"path": long})
		if schemaRefusal(t, res) || !strings.Contains(errorText(t, res), "names no file") {
			t.Fatalf("1024 characters: %s", textOf(res))
		}
		for _, p := range []string{strings.Repeat("a", 1025), ""} {
			if !schemaRefusal(t, call(t, session, "verify_record", map[string]any{"path": p})) {
				t.Fatalf("%d characters were not refused by the schema", len(p))
			}
		}
	})
	t.Run("E-mcp-path-14", func(t *testing.T) {
		must(t, os.WriteFile(filepath.Join(dir, "café.json"), []byte("{}"), 0o644))
		out := structured(t, call(t, session, "verify_record", map[string]any{"path": "café.json"}))
		seen := argsSeen(t, v)
		if seen[len(seen)-1] != filepath.Join(dir, "café.json") {
			t.Fatalf("verifier saw %v; answer %v", seen, out["arguments"])
		}
	})
	t.Run("E-mcp-path-16", func(t *testing.T) {
		outside := t.TempDir()
		must(t, os.WriteFile(filepath.Join(outside, "k.txt"), []byte("AAAA"), 0o644))
		must(t, os.Symlink(filepath.Join(outside, "k.txt"), filepath.Join(dir, "outside-key.txt")))
		must(t, os.Remove(v.argsFile))
		for _, args := range []map[string]any{
			{"path": "records/bundle.json", "signoff_path": "../signoffs.json"},
			{"path": "records/bundle.json", "signoff_path": "/etc/passwd"},
			{"path": "records/bundle.json", "approver_public_key_path": "outside-key.txt"},
			{"path": "records/bundle.json", "approver_public_key_path": "records/../../k.txt"},
		} {
			if !call(t, session, "verify_record", args).IsError {
				t.Fatalf("%v was not refused", args)
			}
		}
		if _, err := os.Stat(v.argsFile); err == nil {
			t.Fatal("the verifier ran")
		}
	})
}

// ---- Text cleaning and redaction ----

func TestCaseE_McpClean_Ranges(t *testing.T) {
	t.Run("E-mcp-clean-09", func(t *testing.T) {
		spans := [][2]rune{{127, 159}, {0x034F, 0x034F}, {0x061C, 0x061C}, {0x115F, 0x1160}, {0x17B4, 0x17B5}, {0x180B, 0x180F}, {0x3164, 0x3164}, {0xFFA0, 0xFFA0}, {0xFFF0, 0xFFFB}, {0x1D173, 0x1D17A}, {0xFE00, 0xFE0F}}
		for _, s := range spans {
			for r := s[0]; r <= s[1]; r++ {
				if got := CleanString("a" + string(r) + "b"); got != "ab" {
					t.Fatalf("U+%04X kept: %q", r, got)
				}
			}
		}
		// A Go string cannot hold a lone surrogate (JSON decoding turns one
		// into U+FFFD), so the surrogate range is checked against the list.
		for _, r := range []rune{0xD800, 0xDBFF, 0xDC00, 0xDFFF} {
			if !inRanges(r, contract.Implementation.TextCleaning.Remove) {
				t.Fatalf("U+%04X is not on the remove list", r)
			}
		}
	})
	t.Run("E-mcp-clean-10", func(t *testing.T) {
		for r := rune(0x1BCA0); r <= 0x1BCA3; r++ {
			if got := CleanString("a" + string(r) + "b"); got != "a"+string(r)+"b" {
				t.Fatalf("U+%04X removed", r)
			}
		}
	})
	t.Run("E-mcp-clean-17", func(t *testing.T) {
		r := NewRedactor([]string{"abc1234"})
		if got := r.Text("x abc1234 y"); got != "x abc1234 y" {
			t.Fatal(got)
		}
		if got := NewRedactor([]string{"abc12345"}).Text("x abc12345 y"); got != "x [redacted] y" {
			t.Fatal(got)
		}
	})
	t.Run("E-mcp-clean-18", func(t *testing.T) {
		r := NewRedactor([]string{"abcdefgh", "abcdefghijkl"})
		if got := r.Text("<abcdefghijkl>"); got != "<[redacted]>" {
			t.Fatal(got)
		}
	})
	t.Run("E-mcp-clean-20", func(t *testing.T) {
		raw := strings.Repeat("ab\u200b", 400000)
		if got := CleanString(raw); got != strings.Repeat("ab", 400000) {
			t.Fatalf("cleaned length %d", len(got))
		}
	})
}

func TestCaseE_McpClean_ThroughTheServer(t *testing.T) {
	httpToken := "tok-" + strings.Repeat("Q", 36)
	requestKey := []byte(strings.Repeat("\x0b", 32))
	upperHex := strings.ToUpper(hex.EncodeToString(requestKey))
	split := httpToken[:10] + "\u200b" + httpToken[10:]
	big := strings.Repeat("xy\u2060", 350000) // just over 1 MB
	record := map[string]any{
		"k\u200bey": "v",
		"token":     "t=" + httpToken,
		"upper":     "k=" + upperHex,
		"split":     split,
		"big":       big,
	}
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/runs/4/artifacts" {
			return &answer{status: 200, body: record}
		}
		return keyCheck(e, nil)
	})
	session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey, HTTPToken: httpToken, RequestKey: requestKey})
	rec := structured(t, call(t, session, "get_record", map[string]any{"run_id": 4}))["record"].(map[string]any)
	t.Run("E-mcp-clean-11", func(t *testing.T) {
		if rec["key"] != "v" {
			t.Fatalf("%v", rec)
		}
	})
	t.Run("E-mcp-clean-15", func(t *testing.T) {
		if rec["token"] != "t=[redacted]" {
			t.Fatal(rec["token"])
		}
	})
	t.Run("E-mcp-clean-16", func(t *testing.T) {
		if rec["upper"] != "k=[redacted]" {
			t.Fatal(rec["upper"])
		}
	})
	t.Run("E-mcp-clean-19", func(t *testing.T) {
		if rec["split"] != "[redacted]" {
			t.Fatal(rec["split"])
		}
	})
	t.Run("E-mcp-clean-20", func(t *testing.T) {
		if rec["big"] != strings.Repeat("xy", 350000) {
			t.Fatalf("big field length %d", len(rec["big"].(string)))
		}
	})
}

// ---- verify_record ----

func TestCaseE_McpVrec_Arguments(t *testing.T) {
	session, dir, v := verifySession(t)
	t.Run("E-mcp-vrec-09", func(t *testing.T) {
		structured(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json", "allow_partial": true}))
		want := []any{"--json", "--allow-partial", filepath.Join(dir, "records", "bundle.json")}
		if got := argsSeen(t, v); !reflect.DeepEqual(got, want) {
			t.Fatalf("%v", got)
		}
	})
	t.Run("E-mcp-vrec-11", func(t *testing.T) {
		for _, age := range []string{"1h", "99999h"} {
			structured(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json", "signoff_head_max_age": age}))
			if got := argsSeen(t, v); got[1] != "--signoff-head-max-age" || got[2] != age {
				t.Fatalf("%s: %v", age, got)
			}
		}
		for _, age := range []string{"0h", "100000h", "01h", "1H"} {
			if !schemaRefusal(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json", "signoff_head_max_age": age})) {
				t.Fatalf("%s was not refused", age)
			}
		}
	})
	t.Run("E-mcp-vrec-12", func(t *testing.T) {
		must(t, os.WriteFile(filepath.Join(dir, "a,b.txt"), []byte("AAAA"), 0o644))
		must(t, os.Remove(v.argsFile))
		msg := errorText(t, call(t, session, "verify_feed", map[string]any{"path": "feed.json", "owner_request_key_paths": []any{"owner-1.txt", "a,b.txt"}}))
		if msg != "owner_request_key_paths[1] holds a comma, which the verifier reads as a separator" {
			t.Fatal(msg)
		}
		if _, err := os.Stat(v.argsFile); err == nil {
			t.Fatal("the verifier ran")
		}
	})
	t.Run("E-mcp-vrec-22", func(t *testing.T) {
		out := structured(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json"}))
		if out["verifier"].(map[string]any)["version"] != "verdifax-verify v0.38.0 (test stand-in)" || out["verifier"].(map[string]any)["path"] != v.path {
			t.Fatalf("%v", out["verifier"])
		}
	})
	t.Run("E-mcp-vrec-20", func(t *testing.T) {
		for _, text := range []string{"not json at all", `["a list"]`, `"a string"`, ""} {
			stdout := filepath.Join(t.TempDir(), "out")
			must(t, os.WriteFile(stdout, []byte(text), 0o644))
			t.Setenv("FAKE_VERIFY_STDOUT_FILE", stdout)
			t.Setenv("FAKE_VERIFY_EXIT", "1")
			out := structured(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json"}))
			if out["report"] != nil || out["outcome"] != "failed" || out["exit_code"] != float64(1) {
				t.Fatalf("%q: %v", text, out)
			}
		}
	})
	t.Run("E-mcp-vrec-21", func(t *testing.T) {
		t.Setenv("FAKE_VERIFY_STDOUT_FILE", "")
		t.Setenv("FAKE_VERIFY_EXIT", "0")
		t.Setenv("FAKE_VERIFY_STDERR", strings.Repeat("é", 4500))
		out := structured(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json"}))
		if got := []rune(out["stderr"].(string)); len(got) != 4000 || string(got) != strings.Repeat("é", 4000) {
			t.Fatalf("stderr of %d characters", len(got))
		}
	})
	t.Run("E-mcp-vfeed-03", func(t *testing.T) {
		t.Setenv("FAKE_VERIFY_STDERR", "")
		for code, outcome := range map[string]string{"1": "failed", "2": "unreadable_input"} {
			t.Setenv("FAKE_VERIFY_EXIT", code)
			out := structured(t, call(t, session, "verify_feed", map[string]any{"path": "feed.json"}))
			if out["outcome"] != outcome || out["outcome_meaning"] != contract.Implementation.Verifier.FeedExitCodes[code][1] {
				t.Fatalf("%s: %v", code, out)
			}
		}
	})
	t.Run("E-mcp-vfeed-04", func(t *testing.T) {
		t.Setenv("FAKE_VERIFY_EXIT", "4")
		out := structured(t, call(t, session, "verify_feed", map[string]any{"path": "feed.json"}))
		if out["outcome"] != "unknown_exit_code" || out["exit_code"] != float64(4) {
			t.Fatalf("%v", out)
		}
	})
	t.Run("E-mcp-vfeed-06", func(t *testing.T) {
		h := strings.Repeat("c", 64)
		for _, after := range []string{strings.Repeat("1", 20) + ":" + h, "1:" + strings.ToUpper(h), "1" + h, ":" + h} {
			if !schemaRefusal(t, call(t, session, "verify_feed", map[string]any{"path": "feed.json", "signals_after": after})) {
				t.Fatalf("%s was not refused", after)
			}
		}
		t.Setenv("FAKE_VERIFY_EXIT", "0")
		structured(t, call(t, session, "verify_feed", map[string]any{"path": "feed.json", "signals_after": strings.Repeat("9", 19) + ":" + h}))
	})
	t.Run("E-mcp-vfeed-08", func(t *testing.T) {
		eleven := make([]any, 11)
		for i := range eleven {
			eleven[i] = "owner-1.txt"
		}
		for _, list := range [][]any{{}, eleven} {
			if !schemaRefusal(t, call(t, session, "verify_feed", map[string]any{"path": "feed.json", "owner_request_key_paths": list})) {
				t.Fatalf("%d entries were not refused", len(list))
			}
		}
		structured(t, call(t, session, "verify_feed", map[string]any{"path": "feed.json", "owner_request_key_paths": eleven[:10]}))
	})
}

func TestCaseE_McpVrec_TheProgram(t *testing.T) {
	dir := makeWorkdir(t)
	t.Run("E-mcp-vrec-14", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "verdifax-verify")
		must(t, os.WriteFile(path, []byte("#!/bin/sh\nexit 0\n"), 0o644))
		session := testConnect(t, &Config{BaseURL: "http://127.0.0.1:9", Workdir: dir, VerifierPath: path})
		if msg := errorText(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json"})); msg != "VERDIFAX_VERIFY_PATH does not name a program this server can run" {
			t.Fatal(msg)
		}
	})
	t.Run("E-mcp-vrec-15", func(t *testing.T) {
		work := t.TempDir()
		t.Chdir(work)
		must(t, os.MkdirAll(filepath.Join(work, "rel"), 0o755))
		must(t, os.WriteFile(filepath.Join(work, "rel", "verdifax-verify"), []byte("#!/bin/sh\necho relative\nexit 0\n"), 0o755))
		abs := filepath.Join(work, "abs")
		must(t, os.MkdirAll(abs, 0o755))
		must(t, os.WriteFile(filepath.Join(abs, "verdifax-verify"), []byte("#!/bin/sh\nif [ \"$1\" = --version ]; then echo 'verdifax-verify on PATH'; exit 0; fi\necho '{}'\n"), 0o755))
		t.Setenv("PATH", "rel"+string(os.PathListSeparator)+string(os.PathListSeparator)+abs)
		session := testConnect(t, &Config{BaseURL: "http://127.0.0.1:9", Workdir: dir})
		out := structured(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json"}))
		if out["verifier"].(map[string]any)["path"] != filepath.Join(abs, "verdifax-verify") || out["verifier"].(map[string]any)["version"] != "verdifax-verify on PATH" {
			t.Fatalf("%v", out["verifier"])
		}
	})
	t.Run("E-mcp-vrec-16", func(t *testing.T) {
		if contract.Implementation.Verifier.TimeoutSeconds != 120 {
			t.Fatal(contract.Implementation.Verifier.TimeoutSeconds)
		}
		pidFile := filepath.Join(t.TempDir(), "pid")
		script := writeScript(t, "echo $$ > "+pidFile+"\nexec sleep 30\n")
		// A deadline sooner than the 120 seconds stands in for the limit:
		// runProgram's own timeout is derived from the caller's context.
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		start := time.Now()
		_, _, _, err := runProgram(ctx, script, nil)
		var te *ToolError
		if !errors.As(err, &te) || te.Message != "verdifax-verify did not finish within 120 seconds" {
			t.Fatalf("%v", err)
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("the program was not stopped")
		}
		data, readErr := os.ReadFile(pidFile)
		must(t, readErr)
		pid, _ := strconv.Atoi(strings.TrimSpace(string(data)))
		if syscall.Kill(pid, 0) == nil {
			t.Fatalf("process %d still runs", pid)
		}
	})
	t.Run("E-mcp-vrec-17", func(t *testing.T) {
		script := writeScript(t, "if [ \"$1\" = --version ]; then echo v; exit 0; fi\nexec /usr/bin/head -c 9437184 /dev/zero\n")
		session := testConnect(t, &Config{BaseURL: "http://127.0.0.1:9", Workdir: dir, VerifierPath: script})
		if msg := errorText(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json"})); msg != "verdifax-verify printed more than this server accepts" {
			t.Fatal(msg)
		}
	})
	t.Run("E-mcp-vrec-18", func(t *testing.T) {
		// Also E-mcp-par-17, Go half: exit_code -1.
		script := writeScript(t, "if [ \"$1\" = --version ]; then echo v; exit 0; fi\nkill -9 $$\n")
		session := testConnect(t, &Config{BaseURL: "http://127.0.0.1:9", Workdir: dir, VerifierPath: script})
		out := structured(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json"}))
		if out["exit_code"] != float64(-1) || out["outcome"] != "unknown_exit_code" {
			t.Fatalf("%v", out)
		}
	})
	t.Run("E-mcp-vrec-25", func(t *testing.T) {
		script := writeScript(t, "if [ \"$1\" = --version ]; then echo 'verdifax-verify 0.37.0'; exit 0; fi\necho 'flag provided but not defined: -signoff-head-max-age' >&2\nexit 2\n")
		session := testConnect(t, &Config{BaseURL: "http://127.0.0.1:9", Workdir: dir, VerifierPath: script})
		out := structured(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json", "signoff_head_max_age": "72h"}))
		if out["outcome"] == "verified" || out["outcome"] != "unreadable_input" || !strings.Contains(out["stderr"].(string), "flag provided but not defined: -signoff-head-max-age") {
			t.Fatalf("%v", out)
		}
	})
	t.Run("E-mcp-par-18", func(t *testing.T) {
		// Go half: --version fails, the version is reported as "unknown".
		script := writeScript(t, "if [ \"$1\" = --version ]; then exit 3; fi\necho '{}'\n")
		session := testConnect(t, &Config{BaseURL: "http://127.0.0.1:9", Workdir: dir, VerifierPath: script})
		out := structured(t, call(t, session, "verify_record", map[string]any{"path": "records/bundle.json"}))
		if out["verifier"].(map[string]any)["version"] != "unknown" || out["outcome"] != "verified" {
			t.Fatalf("%v", out)
		}
	})
	t.Run("E-mcp-par-19", func(t *testing.T) {
		// Go half: any execute bit is accepted, even one only group or others have.
		path := filepath.Join(t.TempDir(), "verdifax-verify")
		must(t, os.WriteFile(path, []byte("#!/bin/sh\n"), 0o600))
		must(t, os.Chmod(path, 0o610))
		got, err := findVerifier(path)
		if err != nil || got != path {
			t.Fatalf("%q %v", got, err)
		}
	})
}

// ---- Read tools ----

func TestCaseE_McpGet_Record(t *testing.T) {
	var answerFor func(id string) *answer
	api := startAPI(t, func(e recorded) *answer {
		if strings.HasPrefix(e.path, "/runs/") && strings.HasSuffix(e.path, "/artifacts") {
			return answerFor(strings.TrimSuffix(strings.TrimPrefix(e.path, "/runs/"), "/artifacts"))
		}
		return keyCheck(e, nil)
	})
	session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
	answerFor = func(string) *answer { return &answer{status: 200, body: map[string]any{"kind": "bundle"}} }
	t.Run("E-mcp-get-02", func(t *testing.T) {
		for _, id := range []int64{1, 9007199254740991} {
			out := structured(t, call(t, session, "get_record", map[string]any{"run_id": id}))
			if out["run_id"] != float64(id) {
				t.Fatalf("%v", out)
			}
		}
		last := api.all()[len(api.all())-1]
		if last.path != "/runs/9007199254740991/artifacts" {
			t.Fatal(last.path)
		}
		for _, id := range []any{0, int64(9007199254740992)} {
			if !schemaRefusal(t, call(t, session, "get_record", map[string]any{"run_id": id})) {
				t.Fatalf("%v was not refused", id)
			}
		}
	})
	t.Run("E-mcp-get-03", func(t *testing.T) {
		for _, id := range []any{"5", 1.5, true} {
			if !schemaRefusal(t, call(t, session, "get_record", map[string]any{"run_id": id})) {
				t.Fatalf("%v was not refused", id)
			}
		}
	})
	t.Run("E-mcp-get-05", func(t *testing.T) {
		// Also E-mcp-par-14, Go half.
		for _, body := range []string{"[1,2]", `"text"`, "null", "not json"} {
			answerFor = func(string) *answer { return &answer{status: 200, body: body} }
			if msg := errorText(t, call(t, session, "get_record", map[string]any{"run_id": 2})); msg != "The Verdifax API's bundle is not a JSON object" {
				t.Fatalf("%s: %s", body, msg)
			}
		}
	})
	t.Run("E-mcp-get-07", func(t *testing.T) {
		answerFor = func(string) *answer {
			return &answer{status: 500, body: map[string]any{"ok": false, "error": "internal"}}
		}
		if msg := errorText(t, call(t, session, "get_record", map[string]any{"run_id": 2})); !strings.HasPrefix(msg, "The Verdifax API answered HTTP 500") {
			t.Fatal(msg)
		}
		// The unreachable half is in caselist_e_mcp_fixed_test.go.
	})
}

func TestCaseE_McpList_Records(t *testing.T) {
	var body any
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/runs" {
			return &answer{status: 200, body: body}
		}
		return keyCheck(e, nil)
	})
	session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
	lastQuery := func() map[string]string {
		var q map[string]string
		for _, r := range api.all() {
			if r.path == "/runs" {
				q = map[string]string{"limit": r.query.Get("limit"), "offset": r.query.Get("offset")}
			}
		}
		return q
	}
	t.Run("E-mcp-list-03", func(t *testing.T) {
		body = map[string]any{"ok": true, "runs": []any{}, "total": 0}
		out := structured(t, call(t, session, "list_records", map[string]any{}))
		if out["limit"] != float64(20) || lastQuery()["limit"] != "20" {
			t.Fatalf("%v %v", out, lastQuery())
		}
	})
	t.Run("E-mcp-list-04", func(t *testing.T) {
		for _, args := range []map[string]any{{"limit": 0}, {"limit": 101}, {"offset": -1}} {
			if !schemaRefusal(t, call(t, session, "list_records", args)) {
				t.Fatalf("%v was not refused", args)
			}
		}
	})
	t.Run("E-mcp-list-05", func(t *testing.T) {
		body = map[string]any{"ok": true, "runs": []any{}, "total": 3}
		out := structured(t, call(t, session, "list_records", map[string]any{"offset": 50}))
		if !reflect.DeepEqual(out["runs"], []any{}) || out["total"] != float64(3) || lastQuery()["offset"] != "50" {
			t.Fatalf("%v", out)
		}
	})
	t.Run("E-mcp-list-06", func(t *testing.T) {
		body = map[string]any{"ok": true, "runs": nil, "total": 0}
		out := structured(t, call(t, session, "list_records", map[string]any{}))
		if !reflect.DeepEqual(out["runs"], []any{}) || out["total"] != float64(0) {
			t.Fatalf("%v", out)
		}
	})
	t.Run("E-mcp-par-15", func(t *testing.T) {
		// An answer without total gives null, as in Python and TypeScript.
		body = map[string]any{"ok": true, "runs": []any{map[string]any{"id": 1}}}
		out := structured(t, call(t, session, "list_records", map[string]any{}))
		if v, present := out["total"]; !present || v != nil {
			t.Fatalf("%v", out)
		}
	})
}

func TestCaseE_McpFeed_Read(t *testing.T) {
	var reply *answer
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/signals" {
			return reply
		}
		return keyCheck(e, nil)
	})
	session := testConnect(t, &Config{BaseURL: api.url, FeedKey: feedKey})
	t.Run("E-mcp-feed-04", func(t *testing.T) {
		reply = &answer{status: 200, body: map[string]any{"events": []any{}, "next_after": 501, "newest": 501, "head": testHead}}
		out := structured(t, call(t, session, "read_feed", map[string]any{"after": 501}))
		if !reflect.DeepEqual(out["events"], []any{}) || out["head"] == nil || out["head"].(map[string]any)["sequence"] != float64(501) {
			t.Fatalf("%v", out)
		}
	})
	t.Run("E-mcp-feed-05", func(t *testing.T) {
		reply = &answer{status: 200, body: map[string]any{"events": []any{}, "next_after": 0}}
		structured(t, call(t, session, "read_feed", map[string]any{"limit": 500}))
		last := api.all()[len(api.all())-1]
		if last.query.Get("limit") != "500" {
			t.Fatal(last.query)
		}
		for _, l := range []int{501, 0} {
			if !schemaRefusal(t, call(t, session, "read_feed", map[string]any{"limit": l})) {
				t.Fatalf("%d was not refused", l)
			}
		}
	})
	t.Run("E-mcp-feed-06", func(t *testing.T) {
		reply = &answer{status: 500, body: map[string]any{"ok": false, "error": "feed broke"}}
		if msg := errorText(t, call(t, session, "read_feed", map[string]any{})); msg != "The Verdifax API answered HTTP 500: feed broke" {
			t.Fatal(msg)
		}
	})
}

func feedEvents(from, n int) []any {
	out := make([]any, 0, n)
	for i := from; i < from+n; i++ {
		out = append(out, map[string]any{"specversion": "1.0", "id": strconv.Itoa(i), "data": map[string]any{"kind": "run.sealed", "sequence": i, "entry": map[string]any{"run_id": i, "signoff_required": false}}})
	}
	return out
}

func TestCaseE_McpPend_PendingSignoffs(t *testing.T) {
	var handle func(after, limit int) *answer
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/signals" {
			after, _ := strconv.Atoi(e.query.Get("after"))
			limit, _ := strconv.Atoi(e.query.Get("limit"))
			return handle(after, limit)
		}
		return keyCheck(e, nil)
	})
	session := testConnect(t, &Config{BaseURL: api.url, FeedKey: feedKey})
	t.Run("E-mcp-pend-04", func(t *testing.T) {
		handle = func(int, int) *answer {
			return &answer{status: 200, body: map[string]any{"events": []any{}, "next_after": 0}}
		}
		out := structured(t, call(t, session, "list_pending_signoffs", map[string]any{}))
		if !reflect.DeepEqual(out["run_ids"], []any{}) || out["events_read"] != float64(0) || out["pages_read"] != float64(1) {
			t.Fatalf("%v", out)
		}
	})
	t.Run("E-mcp-pend-05", func(t *testing.T) {
		page := feedEvents(1, 500)
		handle = func(after, _ int) *answer {
			if after == 0 {
				return &answer{status: 200, body: map[string]any{"events": page, "next_after": 500}}
			}
			return &answer{status: 200, body: map[string]any{"events": []any{}, "next_after": 500}}
		}
		out := structured(t, call(t, session, "list_pending_signoffs", map[string]any{}))
		if out["events_read"] != float64(500) || out["pages_read"] != float64(2) {
			t.Fatalf("%v", out)
		}
	})
	t.Run("E-mcp-pend-06", func(t *testing.T) {
		pageBody, _ := json.Marshal(feedEvents(1, 500))
		requests := 0
		handle = func(after, _ int) *answer {
			requests++
			return &answer{status: 200, body: fmt.Sprintf(`{"events":%s,"next_after":%d}`, pageBody, after+500)}
		}
		msg := errorText(t, call(t, session, "list_pending_signoffs", map[string]any{}))
		if msg != "The feed holds more than 100000 events; this tool does not answer from part of a feed" || requests != 200 {
			t.Fatalf("%d requests: %s", requests, msg)
		}
	})
	t.Run("E-mcp-pend-07", func(t *testing.T) {
		page := feedEvents(1, 500)
		handle = func(int, int) *answer {
			return &answer{status: 200, body: map[string]any{"events": page, "next_after": 0}}
		}
		if msg := errorText(t, call(t, session, "list_pending_signoffs", map[string]any{})); msg != "The Verdifax API's feed page names no next place" {
			t.Fatal(msg)
		}
	})
	t.Run("E-mcp-pend-10", func(t *testing.T) {
		s := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
		if msg := errorText(t, call(t, s, "list_pending_signoffs", map[string]any{})); msg != "VERDIFAX_FEED_KEY is not set, so this tool cannot read the signal feed" {
			t.Fatal(msg)
		}
	})
	t.Run("E-mcp-par-16", func(t *testing.T) {
		// Go half: a page with head {} ends the reading.
		page := feedEvents(1, 500)
		calls := 0
		handle = func(after, _ int) *answer {
			calls++
			if after == 0 {
				return &answer{status: 200, body: map[string]any{"events": page, "next_after": 500, "head": map[string]any{}}}
			}
			return &answer{status: 200, body: map[string]any{"events": []any{}, "next_after": 500}}
		}
		res := call(t, session, "list_pending_signoffs", map[string]any{})
		if calls != 1 {
			t.Fatalf("%d pages read: %s", calls, textOf(res))
		}
	})
}

func TestCaseE_McpSig_GetSignoffs(t *testing.T) {
	list := []any{
		map[string]any{"decision": "approve", "signoff_hash": strings.Repeat("1", 64)},
		map[string]any{"decision": "reject", "signoff_hash": strings.Repeat("2", 64)},
		map[string]any{"decision": "approve", "signoff_hash": strings.Repeat("3", 64)},
	}
	api := startAPI(t, func(e recorded) *answer {
		switch e.path {
		case "/runs/5/signoffs":
			return &answer{status: 200, body: list}
		case "/runs/6/signoffs":
			return &answer{status: 404, body: map[string]any{"ok": false, "error": "run not found"}}
		}
		return keyCheck(e, nil)
	})
	session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
	t.Run("E-mcp-sig-03", func(t *testing.T) {
		out := structured(t, call(t, session, "get_signoffs", map[string]any{"run_id": 5}))
		got := out["signoffs"].([]any)
		if len(got) != 3 {
			t.Fatalf("%v", got)
		}
		for i, want := range []string{"approve", "reject", "approve"} {
			if got[i].(map[string]any)["decision"] != want || got[i].(map[string]any)["signoff_hash"] != list[i].(map[string]any)["signoff_hash"] {
				t.Fatalf("%d: %v", i, got[i])
			}
		}
	})
	t.Run("E-mcp-sig-04", func(t *testing.T) {
		if msg := errorText(t, call(t, session, "get_signoffs", map[string]any{"run_id": 6})); msg != "The Verdifax API answered HTTP 404: run not found" {
			t.Fatal(msg)
		}
	})
}

func TestCaseE_McpPol_TestPolicy(t *testing.T) {
	var docs []string
	api := startAPI(t, func(e recorded) *answer {
		if e.path == "/policies/test" {
			var body map[string]any
			_ = json.Unmarshal([]byte(e.body), &body)
			if d, ok := body["document"].(string); ok {
				docs = append(docs, d)
			}
			if body["document_hash"] == strings.Repeat("e", 64) {
				return &answer{status: 404, body: map[string]any{"ok": false, "error": "policy not found"}}
			}
			return &answer{status: 200, body: map[string]any{"ok": true, "sealed": false, "outcome": "allow", "fired_rule_id": "r", "reason_code": "OK"}}
		}
		return keyCheck(e, nil)
	})
	dir := makeWorkdir(t)
	session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey, Workdir: dir})
	t.Run("E-mcp-pol-07", func(t *testing.T) {
		limit := contract.Implementation.Limits.MaxPolicyDocumentBytes
		if limit != 1048576 {
			t.Fatal(limit)
		}
		must(t, os.WriteFile(filepath.Join(dir, "exact.json"), bytes.Repeat([]byte("a"), limit), 0o644))
		must(t, os.WriteFile(filepath.Join(dir, "over.json"), bytes.Repeat([]byte("a"), limit+1), 0o644))
		structured(t, call(t, session, "test_policy", map[string]any{"inputs": map[string]any{}, "document_path": "exact.json"}))
		if len(docs) != 1 || len(docs[0]) != limit {
			t.Fatal("the 1 MiB document was not sent whole")
		}
		if msg := errorText(t, call(t, session, "test_policy", map[string]any{"inputs": map[string]any{}, "document_path": "over.json"})); msg != "document_path is larger than 1 MB" {
			t.Fatal(msg)
		}
		if len(docs) != 1 {
			t.Fatal("the larger document was sent")
		}
	})
	// E-mcp-pol-08 and E-mcp-par-13 (Go half): see caselist_e_mcp_fixed_test.go;
	// the Go server refuses a policy file that is not UTF-8.
	t.Run("E-mcp-pol-09", func(t *testing.T) {
		if !schemaRefusal(t, call(t, session, "test_policy", map[string]any{"document_hash": strings.Repeat("f", 64)})) {
			t.Fatal("not refused")
		}
	})
	t.Run("E-mcp-pol-10", func(t *testing.T) {
		if !schemaRefusal(t, call(t, session, "test_policy", map[string]any{"inputs": map[string]any{}, "document_hash": strings.Repeat("F", 64)})) {
			t.Fatal("not refused")
		}
	})
	t.Run("E-mcp-pol-11", func(t *testing.T) {
		if msg := errorText(t, call(t, session, "test_policy", map[string]any{"inputs": map[string]any{}, "document_hash": strings.Repeat("e", 64)})); msg != "The Verdifax API answered HTTP 404: policy not found" {
			t.Fatal(msg)
		}
	})
}

// ---- seal_decision ----

func TestCaseE_McpSeal_Schema(t *testing.T) {
	api := sealAPI(t)
	session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
	refused := func(t *testing.T, extra map[string]any) {
		t.Helper()
		if !schemaRefusal(t, call(t, session, "seal_decision", mergeArgs(sealArgs, extra))) {
			t.Fatalf("%v was not refused by the schema", extra)
		}
	}
	accepted := func(t *testing.T, extra map[string]any) {
		t.Helper()
		structured(t, call(t, session, "seal_decision", mergeArgs(sealArgs, extra)))
	}
	t.Run("E-mcp-seal-06", func(t *testing.T) {
		refused(t, map[string]any{"attested_context": map[string]any{"client_name": "forged"}})
		refused(t, map[string]any{"attested_context": map[string]any{"actor_id": "a", "client_version": "1"}})
	})
	t.Run("E-mcp-seal-18", func(t *testing.T) {
		accepted(t, map[string]any{"payload_text": strings.Repeat("p", 100000)})
		refused(t, map[string]any{"payload_text": strings.Repeat("p", 100001)})
	})
	t.Run("E-mcp-seal-19", func(t *testing.T) {
		accepted(t, map[string]any{"route_id": strings.Repeat("r", 256)})
		refused(t, map[string]any{"route_id": strings.Repeat("r", 257)})
		refused(t, map[string]any{"route_id": "café/route"})
	})
	t.Run("E-mcp-seal-20", func(t *testing.T) {
		for _, bad := range []string{strings.Repeat("A", 64), strings.Repeat("a", 63), strings.Repeat("g", 64), strings.Repeat("a", 65)} {
			refused(t, map[string]any{"program_id": bad})
			refused(t, map[string]any{"registry_record_hash": bad})
		}
	})
	t.Run("E-mcp-seal-21", func(t *testing.T) {
		refused(t, map[string]any{"attested_context": map[string]any{}})
	})
	t.Run("E-mcp-seal-22", func(t *testing.T) {
		accepted(t, map[string]any{"attested_context": map[string]any{"model_temperature": 0}})
		accepted(t, map[string]any{"attested_context": map[string]any{"model_temperature": 100}})
		refused(t, map[string]any{"attested_context": map[string]any{"model_temperature": 101}})
	})
	t.Run("E-mcp-seal-23", func(t *testing.T) {
		accepted(t, map[string]any{"policy_context": map[string]any{"classification": "TS_SCI"}})
		refused(t, map[string]any{"policy_context": map[string]any{"classification": "public"}})
	})
	t.Run("E-mcp-seal-25", func(t *testing.T) {
		accepted(t, map[string]any{"policy_context": map[string]any{"data_use": map[string]any{"purpose": "claims-review", "categories": []any{"health"}, "reference": "hmac-sha256:" + strings.Repeat("a", 64)}}})
		twentyOne := make([]any, 21)
		for i := range twentyOne {
			twentyOne[i] = "c" + strconv.Itoa(i)
		}
		for _, du := range []map[string]any{
			{"purpose": "Claims-Review"},
			{"purpose": strings.Repeat("a", 65)},
			{"categories": twentyOne},
			{"categories": []any{"health", "health"}},
			{"reference": "hmac-sha256:xyz"},
			{"reference": "patient-1234"},
		} {
			refused(t, map[string]any{"policy_context": map[string]any{"data_use": du}})
		}
	})
	t.Run("E-mcp-seal-26", func(t *testing.T) {
		checks := make([]any, 51)
		for i := range checks {
			checks[i] = map[string]any{"name": "c", "result": "pass"}
		}
		refused(t, map[string]any{"policy_context": map[string]any{"data_quality": map[string]any{"checks": checks}}})
		accepted(t, map[string]any{"policy_context": map[string]any{"data_quality": map[string]any{"checks": checks[:50]}}})
	})
	t.Run("E-mcp-par-23", func(t *testing.T) {
		// Go half of the rule all three must keep: a final line feed is refused.
		refused(t, map[string]any{"program_id": strings.Repeat("a", 64) + "\n"})
		refused(t, map[string]any{"route_id": "abc\n"})
		ps := testConnect(t, baseConfig())
		for _, args := range []map[string]any{
			{"kind": "record", "run_id": 1, "digest": strings.Repeat("a", 64) + "\n", "decision": "approve"},
			{"kind": "job", "run_id": 1, "digest": strings.Repeat("a", 64), "job_id": "abc\n", "decision": "approve"},
		} {
			if !schemaRefusal(t, call(t, ps, "prepare_signoff", args)) {
				t.Fatalf("%v was not refused", args)
			}
		}
	})
	if n := len(executeBodies(api)); n != 7 {
		t.Fatalf("%d bodies sent; only the accepted calls may send one", n)
	}
}

func TestCaseE_McpSeal_BodyAndAnswers(t *testing.T) {
	t.Run("E-mcp-seal-05", func(t *testing.T) {
		api := sealAPI(t)
		session := connect(t, &Config{BaseURL: api.url, APIKey: memberKey}, Grants{}, "Only A Name", "")
		structured(t, call(t, session, "seal_decision", sealArgs))
		var sent map[string]any
		must(t, json.Unmarshal([]byte(executeBodies(api)[0]), &sent))
		if !reflect.DeepEqual(sent["attested_context"], map[string]any{"attested": true, "client_name": "Only A Name"}) {
			t.Fatalf("%v", sent["attested_context"])
		}
	})
	t.Run("E-mcp-seal-15", func(t *testing.T) {
		api := sealAPI(t)
		session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
		for field, extra := range map[string]map[string]any{
			"arguments.attested_context.actor_id":             {"attested_context": map[string]any{"actor_id": "ann\u200bie"}},
			"arguments.policy_context.data_use.categories[0]": {"policy_context": map[string]any{"data_use": map[string]any{"categories": []any{"he\u202ealth"}}}},
		} {
			// A hidden character in a field that has a pattern is refused by
			// the schema, which names the field by its schema path; any other
			// field is refused by the hidden-character check, named by its path.
			msg := errorText(t, call(t, session, "seal_decision", mergeArgs(sealArgs, extra)))
			schemaPath := "/properties/" + strings.Join(strings.Split(strings.TrimSuffix(strings.TrimPrefix(field, "arguments."), "[0]"), "."), "/properties/")
			if msg != field+" holds a control or zero-width character; seal plain text only" && !(strings.HasPrefix(msg, "Refused: validating") && strings.Contains(msg, schemaPath)) {
				t.Fatalf("%s: %s", field, msg)
			}
		}
		if len(api.all()) != 0 {
			t.Fatal("a request was sent")
		}
	})
	t.Run("E-mcp-seal-16", func(t *testing.T) {
		api := sealAPI(t)
		session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
		for _, sep := range []string{"\u2028", "\u2029"} {
			msg := errorText(t, call(t, session, "seal_decision", mergeArgs(sealArgs, map[string]any{"payload_text": "line" + sep + "next"})))
			if !strings.HasPrefix(msg, "arguments.payload_text holds a control or zero-width character") {
				t.Fatal(msg)
			}
		}
		if len(api.all()) != 0 {
			t.Fatal("a request was sent")
		}
	})
	t.Run("E-mcp-par-20", func(t *testing.T) {
		// Go half: the first field in sorted order is named.
		api := sealAPI(t)
		session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
		msg := errorText(t, call(t, session, "seal_decision", mergeArgs(sealArgs, map[string]any{"payload_text": "p\u200b", "ai_output_text": "a\u200b"})))
		if !strings.HasPrefix(msg, "arguments.ai_output_text holds") {
			t.Fatal(msg)
		}
	})
	t.Run("E-mcp-par-12", func(t *testing.T) {
		// Go half: a lone surrogate is decoded as U+FFFD and the changed text is sealed.
		api := sealAPI(t)
		session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
		raw := json.RawMessage(`{"program_id":"` + strings.Repeat("a", 64) + `","route_id":"r","registry_record_hash":"` + strings.Repeat("b", 64) + `","payload_text":"a\ud800b"}`)
		res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "seal_decision", Arguments: raw})
		must(t, err)
		structured(t, res)
		var sent map[string]any
		must(t, json.Unmarshal([]byte(executeBodies(api)[0]), &sent))
		if sent["payload_text"] != "a\uFFFDb" {
			t.Fatalf("%q", sent["payload_text"])
		}
	})
	t.Run("E-mcp-par-22", func(t *testing.T) {
		// Go half: a whole number written 1.0 is sent as 1.
		api := sealAPI(t)
		session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
		raw := json.RawMessage(`{"program_id":"` + strings.Repeat("a", 64) + `","route_id":"r","registry_record_hash":"` + strings.Repeat("b", 64) + `","payload_text":"x","attested_context":{"actor_id":"a"},"policy_context":{"session_age_seconds":1.0}}`)
		res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "seal_decision", Arguments: raw})
		must(t, err)
		structured(t, res)
		if body := executeBodies(api)[0]; !strings.Contains(body, `"session_age_seconds":1}`) {
			t.Fatal(body)
		}
	})
	t.Run("E-mcp-seal-11", func(t *testing.T) {
		api := startAPI(t, func(e recorded) *answer {
			if e.path == "/execute" {
				return &answer{status: 503, body: map[string]any{"ok": false, "error": "try later"}}
			}
			return nil
		})
		session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
		if msg := errorText(t, call(t, session, "seal_decision", sealArgs)); msg != "The Verdifax API answered HTTP 503: try later" {
			t.Fatal(msg)
		}
		if n := len(executeBodies(api)); n != 1 {
			t.Fatalf("%d attempts; a POST is never retried", n)
		}
		if contract.Implementation.Limits.RequestTimeoutSeconds != 60 {
			t.Fatal(contract.Implementation.Limits.RequestTimeoutSeconds)
		}
		// The time limit itself, with a shorter limit standing in for 60 s.
		slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-r.Context().Done():
			case <-time.After(5 * time.Second):
			}
		}))
		defer slow.Close()
		_, err := request(context.Background(), slow.URL, memberKey, "POST", "/execute", []byte("{}"), 200*time.Millisecond)
		var te *ToolError
		if !errors.As(err, &te) || !strings.Contains(te.Message, "could not be reached") {
			t.Fatal(err)
		}
	})
	t.Run("E-mcp-seal-12", func(t *testing.T) {
		for _, body := range []string{"[1]", `"done"`, "not json"} {
			api := startAPI(t, func(e recorded) *answer {
				if e.path == "/execute" {
					return &answer{status: 200, body: body}
				}
				return nil
			})
			session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
			if msg := errorText(t, call(t, session, "seal_decision", sealArgs)); msg != "The Verdifax API did not answer with a run result" {
				t.Fatalf("%s: %s", body, msg)
			}
		}
	})
	t.Run("E-mcp-seal-32", func(t *testing.T) {
		api := startAPI(t, func(e recorded) *answer {
			if e.path == "/execute" {
				return &answer{status: 200, body: map[string]any{"ok": true, "run_id": 77, "record_hash": strings.Repeat("7", 64), "outcome": "halted"}}
			}
			return nil
		})
		session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
		out := structured(t, call(t, session, "seal_decision", sealArgs))
		if out["answer"].(map[string]any)["outcome"] != "halted" || out["http_status"] != float64(200) || out["run_id"] != float64(77) {
			t.Fatalf("%v", out)
		}
	})
	t.Run("E-mcp-seal-33", func(t *testing.T) {
		big := `{"ok":true,"run_id":1,"pad":"` + strings.Repeat("a", contract.Implementation.Limits.MaxAnswerBytes) + `"}`
		api := startAPI(t, func(e recorded) *answer {
			if e.path == "/execute" {
				return &answer{status: 200, body: big}
			}
			return nil
		})
		session := testConnect(t, &Config{BaseURL: api.url, APIKey: memberKey})
		if msg := errorText(t, call(t, session, "seal_decision", sealArgs)); msg != "The Verdifax API's answer is larger than this server accepts" {
			t.Fatal(msg)
		}
	})
}

func sealSigned(t *testing.T, payload string) (map[string]any, string, ed25519.PublicKey) {
	t.Helper()
	seed := bytes.Repeat([]byte{0x2a}, 32)
	api := sealAPI(t)
	session := connect(t, &Config{BaseURL: api.url, APIKey: memberKey, RequestKey: seed}, Grants{}, "c", "1")
	out := structured(t, call(t, session, "seal_decision", mergeArgs(sealArgs, map[string]any{"payload_text": payload})))
	if out["signed"] != true || out["sealed"] != true {
		t.Fatalf("%v", out)
	}
	return out, executeBodies(api)[0], ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey)
}

func checkSealSignature(t *testing.T, sent string, payloadHash string, public ed25519.PublicKey) bool {
	t.Helper()
	var body struct {
		SignedRequest    string            `json:"signed_request"`
		RequestSignature map[string]string `json:"request_signature"`
	}
	must(t, json.Unmarshal([]byte(sent), &body))
	sig := body.RequestSignature
	preimage := requestSignaturePreimageV2(sha256Hex(body.SignedRequest), payloadHash, sealArgs["program_id"].(string), sealArgs["route_id"].(string),
		sealArgs["registry_record_hash"].(string), "", sig["signed_at"], sig["nonce"])
	signature, _ := base64.StdEncoding.DecodeString(sig["signature"])
	return ed25519.Verify(public, preimage, signature)
}

func TestCaseE_McpSeal_SignedText(t *testing.T) {
	t.Run("E-mcp-seal-29", func(t *testing.T) {
		payload := `if a < b && c > d then "deny" & log`
		_, sent, public := sealSigned(t, payload)
		var body map[string]any
		must(t, json.Unmarshal([]byte(sent), &body))
		inner := body["signed_request"].(string)
		if !strings.Contains(inner, `a < b && c > d`) || strings.Contains(inner, `\u003c`) || strings.Contains(inner, `\u0026`) {
			t.Fatalf("signed text %q", inner)
		}
		var decoded map[string]any
		must(t, json.Unmarshal([]byte(inner), &decoded))
		if decoded["payload_text"] != payload {
			t.Fatalf("%q", decoded["payload_text"])
		}
		if !checkSealSignature(t, sent, sha256Hex(payload), public) {
			t.Fatal("the signature does not verify over the exact text")
		}
	})
	t.Run("E-mcp-seal-31", func(t *testing.T) {
		payload := `{"a":2,"b":1}`
		_, sent, public := sealSigned(t, payload)
		// For canonical JSON the hash of the text equals the hash of the
		// canonical form the server records in envelope.payload_hash.
		var v any
		must(t, json.Unmarshal([]byte(payload), &v))
		canonical, err := canonicalJSON(v)
		must(t, err)
		if canonical != payload || !checkSealSignature(t, sent, sha256Hex(canonical), public) {
			t.Fatal("a canonical JSON payload does not verify")
		}
	})
}

// ---- prepare_signoff ----

func TestCaseE_McpPrep_Signoff(t *testing.T) {
	session := testConnect(t, baseConfig())
	digest := strings.Repeat("d", 64)
	t.Run("E-mcp-prep-09", func(t *testing.T) {
		out := structured(t, call(t, session, "prepare_signoff", map[string]any{"kind": "receipt", "run_id": 9, "digest": digest, "decision": "reject"}))
		if out["decision"] != "reject" || !strings.Contains(out["command"].(string), `, "reject", key)`) || strings.Contains(out["command"].(string), "approve") {
			t.Fatalf("%v", out["command"])
		}
	})
	t.Run("E-mcp-prep-10", func(t *testing.T) {
		job := strings.Repeat("j", 128)
		out := structured(t, call(t, session, "prepare_signoff", map[string]any{"kind": "job", "run_id": 9, "digest": digest, "job_id": job, "decision": "approve"}))
		if out["target"].(map[string]any)["job_id"] != job {
			t.Fatalf("%v", out)
		}
		for _, args := range []map[string]any{
			{"kind": "job", "run_id": 9, "digest": digest, "job_id": strings.Repeat("j", 129), "decision": "approve"},
			{"kind": "record", "run_id": 9, "digest": strings.ToUpper(digest), "decision": "approve"},
		} {
			if !schemaRefusal(t, call(t, session, "prepare_signoff", args)) {
				t.Fatalf("%v was not refused", args)
			}
		}
	})
}

// ---- Parity gaps, Go half ----

func TestCaseE_McpPar_GoHalf(t *testing.T) {
	t.Run("E-mcp-par-02", func(t *testing.T) {
		session := testConnect(t, baseConfig())
		res := call(t, session, "seal_decision", mergeArgs(sealArgs, map[string]any{"program_id": "<&>"}))
		if !res.IsError || !strings.Contains(textOf(res), `\u003c\u0026\u003e`) || strings.Contains(textOf(res), "<&>") {
			t.Fatalf("%s", textOf(res))
		}
		if msg := errorText(t, res); !strings.HasPrefix(msg, "Refused: ") || !strings.Contains(msg, "<&>") {
			t.Fatal(msg)
		}
	})
	t.Run("E-mcp-par-03", func(t *testing.T) {
		if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_BASE_URL": "http://LOCALHOST:8080"})); !isStartup(err, "plain http is accepted only for this machine") {
			t.Fatal(err)
		}
	})
	t.Run("E-mcp-par-04", func(t *testing.T) {
		cfg, err := LoadConfig(envOf(map[string]string{"VERDIFAX_BASE_URL": "  https://api.example.com/  "}))
		must(t, err)
		if cfg.BaseURL != "https://api.example.com" {
			t.Fatalf("%q", cfg.BaseURL)
		}
	})
	t.Run("E-mcp-par-05", func(t *testing.T) {
		cfg, err := LoadConfig(envOf(map[string]string{"VERDIFAX_BASE_URL": "https://api.example.com:443/"}))
		must(t, err)
		if cfg.BaseURL != "https://api.example.com:443" {
			t.Fatalf("%q", cfg.BaseURL)
		}
	})
	t.Run("E-mcp-par-07", func(t *testing.T) {
		if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_MCP_HTTP_TOKEN": strings.Repeat("é", 31)})); !isStartup(err, "at least 32") {
			t.Fatalf("31 runes (62 bytes): %v", err)
		}
		if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_MCP_HTTP_TOKEN": strings.Repeat("é", 32)})); err != nil {
			t.Fatalf("32 runes: %v", err)
		}
		if _, err := LoadConfig(envOf(map[string]string{"VERDIFAX_MCP_HTTP_TOKEN": strings.Repeat("😀", 16)})); !isStartup(err, "at least 32") {
			t.Fatalf("16 emoji (32 UTF-16 units): %v", err)
		}
	})
	t.Run("E-mcp-par-21", func(t *testing.T) {
		session := testConnect(t, baseConfig())
		res, err := session.CallTool(context.Background(), &mcp.CallToolParams{Name: "prepare_signoff", Arguments: json.RawMessage(`[1,2]`)})
		if err != nil {
			t.Fatalf("protocol error: %v", err)
		}
		if msg := errorText(t, res); msg != "Refused: the arguments are not a JSON object" {
			t.Fatal(msg)
		}
	})
}
