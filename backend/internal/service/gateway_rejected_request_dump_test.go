//go:build unit

package service

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/Wei-Shaw/sub2api/internal/pkg/httputil"
	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/require"
)

// 分块行按 part 顺序拼接后必须能还原出原始请求，且鉴权头不得以明文出现。
func TestEncodeRejectedRequestDumpRoundTrip(t *testing.T) {
	noise := make([]byte, 32<<10)
	_, _ = rand.Read(noise)
	body := json.RawMessage(`{"messages":"` + hex.EncodeToString(noise) + `"}`)
	lines := encodeRejectedRequestDump(rejectedRequestDump{
		RequestID:     "req-1",
		ClientBody:    body,
		ClientHeaders: headersForDump(http.Header{"Authorization": {"Bearer secret-token"}, "Cookie": {"secret-cookie"}}),
	})
	require.Greater(t, len(lines), 1)

	got, raw := decodeRejectedRequestDump(t, lines, "req-1")
	require.JSONEq(t, string(body), string(got.ClientBody))
	require.Equal(t, []string{"Bearer [redacted]"}, got.ClientHeaders["Authorization"])
	require.NotContains(t, raw, "secret-")
}

// 到过上游或客户端识别没过的失败请求要带原始请求体写出来；成功请求和本地限流不写。
func TestRejectedRequestDumpMiddleware(t *testing.T) {
	gin.SetMode(gin.TestMode)
	var out bytes.Buffer
	rejectedRequestDumpOut = &out
	t.Cleanup(func() { rejectedRequestDumpOut = os.Stdout })

	r := gin.New()
	r.Use(RejectedRequestDumpMiddleware())
	r.POST("/v1/messages", func(c *gin.Context) {
		body, _ := io.ReadAll(c.Request.Body)
		switch {
		case bytes.Contains(body, []byte("ok")):
			c.JSON(http.StatusOK, gin.H{})
		case bytes.Contains(body, []byte("limit")):
			c.JSON(http.StatusTooManyRequests, gin.H{"error": "Concurrency limit exceeded"})
		case bytes.Contains(body, []byte("notcc")):
			c.JSON(http.StatusServiceUnavailable, gin.H{"error": "No available accounts: " + ErrClaudeCodeOnly.Error()})
		case bytes.Contains(body, []byte("stream")):
			c.Status(http.StatusOK)
			MarkOpsStreamError(c, "api_error", ErrClaudeCodeOnly.Error(), http.StatusServiceUnavailable)
		default:
			resp := &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("Error"))}
			recordRejectedUpstream(c, &Account{ID: 7}, http.Header{"X-Api-Key": {"sk-upstream"}}, []byte(`{"rewritten":true}`), resp)
			rest, _ := io.ReadAll(resp.Body)
			c.JSON(http.StatusForbidden, gin.H{"upstream": string(rest)})
		}
	})
	post := func(body string) []string {
		out.Reset()
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		req.Body = httputil.NewPrereadBody([]byte(body))
		r.ServeHTTP(httptest.NewRecorder(), req)
		return strings.Split(strings.TrimSpace(out.String()), "\n")
	}

	require.Equal(t, []string{""}, post(`{"a":"ok"}`))
	require.Equal(t, []string{""}, post(`{"a":"limit"}`))

	local, _ := decodeRejectedRequestDump(t, post(`{"a":"notcc"}`), "")
	require.JSONEq(t, `{"a":"notcc"}`, string(local.ClientBody))
	require.Nil(t, local.Upstream)

	streamed, _ := decodeRejectedRequestDump(t, post(`{"a":"stream"}`), "")
	require.Len(t, streamed.StreamErrors, 1)

	got, raw := decodeRejectedRequestDump(t, post(`{"a":"bad"}`), "")
	require.Equal(t, "/v1/messages", got.Path)
	require.JSONEq(t, `{"a":"bad"}`, string(got.ClientBody))
	require.Equal(t, http.StatusForbidden, got.ResponseStatus)
	require.JSONEq(t, `{"upstream":"Error"}`, got.ResponseBody)
	require.Equal(t, int64(7), got.Upstream.AccountID)
	require.JSONEq(t, `{"rewritten":true}`, string(got.Upstream.Body))
	require.Equal(t, "Error", got.Upstream.ResponseBody)
	require.NotContains(t, raw, "sk-upstream")
}

func decodeRejectedRequestDump(t *testing.T, lines []string, requestID string) (rejectedRequestDump, string) {
	t.Helper()
	var encoded strings.Builder
	for i, line := range lines {
		require.LessOrEqual(t, len(line), rejectedRequestDumpChunkSize+64)
		chunk, ok := strings.CutPrefix(line, fmt.Sprintf("%s id=%s part=%d/%d ", rejectedRequestDumpMarker, requestID, i+1, len(lines)))
		require.True(t, ok, line)
		encoded.WriteString(chunk)
	}
	packed, err := base64.StdEncoding.DecodeString(encoded.String())
	require.NoError(t, err)
	zr, err := gzip.NewReader(bytes.NewReader(packed))
	require.NoError(t, err)
	raw, err := io.ReadAll(zr)
	require.NoError(t, err)

	var got rejectedRequestDump
	require.NoError(t, json.Unmarshal(raw, &got))
	return got, string(raw)
}
