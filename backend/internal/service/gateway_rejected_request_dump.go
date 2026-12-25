package service

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/Wei-Shaw/sub2api/internal/pkg/ctxkey"
	"github.com/Wei-Shaw/sub2api/internal/pkg/httputil"
	"github.com/gin-gonic/gin"
)

const (
	rejectedRequestDumpMarker = "rejectdump"
	// 容器运行时会把超过 16KB 的行拆成多段，分块要留足余量。
	rejectedRequestDumpChunkSize       = 8000
	rejectedRequestDumpUpstreamKey     = "rejected_request_dump_upstream"
	rejectedRequestDumpMaxRequestBody  = 4 << 20
	rejectedRequestDumpMaxResponseBody = 64 << 10
)

var rejectedRequestDumpOut io.Writer = os.Stdout

type rejectedRequestDump struct {
	RequestID       string                `json:"request_id"`
	ClientRequestID string                `json:"client_request_id"`
	Method          string                `json:"method"`
	Path            string                `json:"path"`
	IsClaudeCode    bool                  `json:"is_claude_code"`
	ClientHeaders   http.Header           `json:"client_headers"`
	ClientBody      json.RawMessage       `json:"client_body"`
	ResponseStatus  int                   `json:"response_status"`
	ResponseBody    string                `json:"response_body"`
	StreamErrors    []string              `json:"stream_errors,omitempty"`
	Upstream        *rejectedUpstreamCall `json:"upstream,omitempty"`
}

type rejectedUpstreamCall struct {
	AccountID       int64           `json:"account_id"`
	Headers         http.Header     `json:"headers"`
	Body            json.RawMessage `json:"body,omitempty"`
	ResponseStatus  int             `json:"response_status"`
	ResponseHeaders http.Header     `json:"response_headers"`
	ResponseBody    string          `json:"response_body"`
}

type rejectedResponseRecorder struct {
	gin.ResponseWriter
	buf bytes.Buffer
}

// http.ResponseController 靠 Unwrap 找到底层连接，缺了它上传读超时会失效。
func (w *rejectedResponseRecorder) Unwrap() http.ResponseWriter {
	return w.ResponseWriter
}

func (w *rejectedResponseRecorder) record(b []byte) {
	if w.Status() < http.StatusBadRequest {
		return
	}
	if room := rejectedRequestDumpMaxResponseBody - w.buf.Len(); room > 0 {
		_, _ = w.buf.Write(b[:min(len(b), room)])
	}
}

func (w *rejectedResponseRecorder) Write(b []byte) (int, error) {
	w.record(b)
	return w.ResponseWriter.Write(b)
}

func (w *rejectedResponseRecorder) WriteString(s string) (int, error) {
	w.record([]byte(s))
	return w.ResponseWriter.WriteString(s)
}

// 限流、额度、订阅这类本地拒绝原因已经写在响应里，不需要请求体；这里只留要对照请求才能判断的。
func isUnexplainedLocalRejection(message string) bool {
	return strings.Contains(message, ErrClaudeCodeOnly.Error()) ||
		strings.Contains(message, "blocked by cyber-security policy")
}

// RejectedRequestDumpMiddleware 把被上游拒绝、或本地拒绝但原因要对照请求才能判断的请求完整写到 stdout。
// 必须挂在预读请求体的中间件之后；合成分组的 model 在这之前已被改写，client_body 里是改写后的值。
func RejectedRequestDumpMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		var clientBody []byte
		if pre, ok := c.Request.Body.(*httputil.PrereadBody); ok {
			clientBody = pre.Bytes()
		}
		original := c.Writer
		resp := &rejectedResponseRecorder{ResponseWriter: original}
		c.Writer = resp
		defer func() { c.Writer = original }()

		c.Next()

		// 流已开始后的失败状态码固定是 200，错误只在 SSE 帧里。
		var streamErrors []string
		for _, e := range GetOpsStreamErrors(c) {
			streamErrors = append(streamErrors, fmt.Sprintf("%d %s: %s", e.IntendedStatus, e.ErrType, e.Message))
		}
		if resp.Status() < http.StatusBadRequest && len(streamErrors) == 0 {
			return
		}
		v, _ := c.Get(rejectedRequestDumpUpstreamKey)
		upstream, _ := v.(*rejectedUpstreamCall)
		if upstream == nil && !isUnexplainedLocalRejection(resp.buf.String()+strings.Join(streamErrors, "\n")) {
			return
		}
		if upstream != nil {
			if bytes.Equal(upstream.Body, clientBody) {
				upstream.Body = nil
			} else {
				upstream.Body = rawJSONForDump(upstream.Body)
			}
		}

		ctx := c.Request.Context()
		dump := rejectedRequestDump{
			Method:         c.Request.Method,
			Path:           c.Request.URL.Path,
			IsClaudeCode:   IsClaudeCodeClient(ctx),
			ClientHeaders:  headersForDump(c.Request.Header),
			ClientBody:     rawJSONForDump(clientBody[:min(len(clientBody), rejectedRequestDumpMaxRequestBody)]),
			ResponseStatus: resp.Status(),
			ResponseBody:   resp.buf.String(),
			StreamErrors:   streamErrors,
			Upstream:       upstream,
		}
		dump.RequestID, _ = ctx.Value(ctxkey.RequestID).(string)
		dump.ClientRequestID, _ = ctx.Value(ctxkey.ClientRequestID).(string)

		// 一次写出，并发请求的分块行不会互相穿插。
		_, _ = io.WriteString(rejectedRequestDumpOut, strings.Join(encodeRejectedRequestDump(dump), "\n")+"\n")
	}
}

// recordRejectedUpstream 只保留第一次被上游拒绝的调用，换号重试发的是同一个请求。
func recordRejectedUpstream(c *gin.Context, account *Account, headers http.Header, body []byte, resp *http.Response) {
	if c == nil || resp.StatusCode < http.StatusBadRequest {
		return
	}
	if _, exists := c.Get(rejectedRequestDumpUpstreamKey); exists {
		return
	}
	head, _ := io.ReadAll(io.LimitReader(resp.Body, rejectedRequestDumpMaxResponseBody))
	resp.Body = struct {
		io.Reader
		io.Closer
	}{io.MultiReader(bytes.NewReader(head), resp.Body), resp.Body}

	c.Set(rejectedRequestDumpUpstreamKey, &rejectedUpstreamCall{
		AccountID:       account.ID,
		Headers:         headersForDump(headers),
		Body:            body,
		ResponseStatus:  resp.StatusCode,
		ResponseHeaders: headersForDump(resp.Header),
		ResponseBody:    string(head),
	})
}

func encodeRejectedRequestDump(dump rejectedRequestDump) []string {
	var packed bytes.Buffer
	zw := gzip.NewWriter(&packed)
	_ = json.NewEncoder(zw).Encode(dump)
	_ = zw.Close()
	encoded := base64.StdEncoding.EncodeToString(packed.Bytes())

	total := (len(encoded) + rejectedRequestDumpChunkSize - 1) / rejectedRequestDumpChunkSize
	lines := make([]string, 0, total)
	for i := range total {
		end := min((i+1)*rejectedRequestDumpChunkSize, len(encoded))
		lines = append(lines, fmt.Sprintf("%s id=%s part=%d/%d %s",
			rejectedRequestDumpMarker, dump.RequestID, i+1, total, encoded[i*rejectedRequestDumpChunkSize:end]))
	}
	return lines
}

func headersForDump(h http.Header) http.Header {
	out := h.Clone()
	for k, values := range out {
		for i, v := range values {
			switch strings.ToLower(k) {
			case "x-goog-api-key", "cookie", "set-cookie":
				values[i] = "[redacted]"
			default:
				values[i] = safeHeaderValueForLog(k, v)
			}
		}
	}
	return out
}

func rawJSONForDump(body []byte) json.RawMessage {
	if json.Valid(body) {
		return body
	}
	quoted, _ := json.Marshal(string(body))
	return quoted
}
