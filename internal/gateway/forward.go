package gateway

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/EJCrystal/PrismLLM-Go/internal/config"
	"github.com/EJCrystal/PrismLLM-Go/internal/protocol"
	"github.com/EJCrystal/PrismLLM-Go/internal/requestlog"
	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
)

func retrySeconds(h http.Header) int {
	raw := h.Get("Retry-After")
	if n, err := strconv.Atoi(raw); err == nil {
		return max(0, n)
	}
	if until, err := http.ParseTime(raw); err == nil {
		return max(0, int(time.Until(until).Seconds())+1)
	}
	return 0
}

func (t *proxyTurn) forward(ctx context.Context, req *http.Request, c routing.Candidate, a *requestlog.Attempt) *proxyFailure {
	client, err := t.server.upstreamClient(ctx, c.Key.EgressProxyID)
	if err != nil {
		return &proxyFailure{status: 502, code: "upstream_unreachable", message: "无法连接出口代理", retry: true}
	}
	if c.Key.EgressProxyID != "" {
		defer client.CloseIdleConnections()
	}
	attempt, cancel := context.WithCancel(ctx)
	defer cancel()
	var timer *time.Timer
	if t.log.Stream {
		timer = time.AfterFunc(config.Milliseconds("FIRST_TOKEN_TIMEOUT_MS", 120000), cancel)
		defer timer.Stop()
	}
	resp, err := client.Do(req.WithContext(attempt))
	if err != nil {
		if attempt.Err() != nil {
			return t.interruption(ctx)
		}
		return &proxyFailure{status: 502, code: "upstream_unreachable", message: "无法连接上游", retry: true}
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		a.UpstreamErrorStatusCode = resp.StatusCode
		return t.reportUpstream(resp.StatusCode, body, retrySeconds(resp.Header))
	}
	if t.log.Stream {
		return t.streamResponse(ctx, attempt, c, resp, timer)
	}
	const limit = 64 << 20
	raw, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if ctx.Err() != nil {
		return t.interruption(ctx)
	}
	if err != nil || len(raw) > limit || len(raw) == 0 {
		return &proxyFailure{status: 502, code: "upstream_invalid_response", message: "上游响应无效或超过大小限制", retry: true}
	}
	var info struct {
		Model                string
		Error                json.RawMessage
		Usage, UsageMetadata json.RawMessage
	}
	_ = json.Unmarshal(raw, &info)
	a.UpstreamReportedModel = info.Model
	if len(info.Error) > 0 && string(info.Error) != "null" {
		a.UpstreamErrorStatusCode = resp.StatusCode
		return t.reportUpstream(502, raw, 0)
	}
	l := &t.log
	data, usage, err := protocol.ForChannel(c.Channel.ID).Response(c.Target, l.Protocol, l.Alias, raw)
	if err != nil {
		return &proxyFailure{status: 502, code: "protocol_conversion_failed", message: "无法转换上游响应", retry: true}
	}
	l.Usage = usage
	l.UsageKnown = usage != (protocol.Usage{}) || len(info.Usage) > 0 || len(info.UsageMetadata) > 0
	if c.Channel.RequestPassthrough && c.Target == protocol.Responses {
		passResponseHeaders(t.w.Header(), resp.Header)
	}
	return t.writeResponse(t.mask.RestoreJSON(data), resp.StatusCode, false)
}

// Reset the inactivity deadline on actual upstream bytes, including comments
// that the protocol converter consumes without emitting a client event.
type timedReader struct {
	io.Reader
	timer *time.Timer
	idle  time.Duration
}

func (r timedReader) Read(p []byte) (int, error) {
	n, err := r.Reader.Read(p)
	if n > 0 {
		r.timer.Reset(r.idle)
	}
	return n, err
}
func (t *proxyTurn) streamResponse(ctx, attempt context.Context, c routing.Candidate, resp *http.Response, timer *time.Timer) *proxyFailure {
	l := &t.log
	src := timedReader{resp.Body, timer, config.Milliseconds("IDLE_TIMEOUT_MS", 60000)}
	var disconnected *proxyFailure
	emit := func(chunk []byte) error {
		if l.FirstTokenMs == 0 && len(chunk) > 0 {
			l.FirstTokenMs = max(1, time.Now().UnixMilli()-l.CreatedAt)
		}
		chunk = t.mask.RestoreSSE(chunk)
		if len(chunk) == 0 {
			return nil
		}
		if !t.committed && c.Channel.RequestPassthrough && c.Target == protocol.Responses {
			passResponseHeaders(t.w.Header(), resp.Header)
		}
		disconnected = t.writeResponse(chunk, resp.StatusCode, true)
		if disconnected != nil {
			return io.ErrClosedPipe
		}
		return nil
	}
	usage, err := protocol.ForChannel(c.Channel.ID).Stream(attempt, c.Target, l.Protocol, l.Alias, src, emit)
	if disconnected == nil {
		_ = emit(nil)
	}
	if t.committed {
		l.Usage = usage
		l.UsageKnown = usage != (protocol.Usage{})
	}
	if disconnected != nil {
		return disconnected
	}
	if err == nil {
		return nil
	}
	if attempt.Err() != nil {
		return t.interruption(ctx)
	}
	var sse *protocol.StreamError
	if errors.As(err, &sse) {
		l.UpstreamErrorCode = sse.Code
		return &proxyFailure{status: 502, code: sse.Code, message: requestlog.ScrubError(sse.Message), retry: !t.committed}
	}
	if !t.committed {
		return &proxyFailure{status: 502, code: "upstream_empty_stream", message: "上游未返回有效数据", retry: true}
	}
	return failure(502, "stream_interrupted", "上游流式响应中断")
}
func (t *proxyTurn) writeResponse(data []byte, status int, stream bool) *proxyFailure {
	if !t.committed {
		if stream {
			t.w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
			t.w.Header().Set("Cache-Control", "no-cache")
			t.w.Header().Set("X-Accel-Buffering", "no")
		} else {
			t.w.Header().Set("Content-Type", "application/json; charset=utf-8")
		}
		t.log.StatusCode = status
		t.w.WriteHeader(status)
		t.committed = true
	}
	n, err := t.w.Write(data)
	t.bytesOut += int64(n)
	if err == nil && stream {
		err = http.NewResponseController(t.w).Flush()
	}
	if err != nil {
		return failure(499, "client_disconnect", "客户端连接已断开")
	}
	return nil
}
