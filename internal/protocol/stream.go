package protocol

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"time"
)

const maxEventBytes = 1 << 20
const maxStreamState = 32 << 20

var (
	ErrEventTooLarge  = errors.New("upstream_event_too_large")
	ErrPrefixTooLarge = errors.New("upstream_prefix_too_large")
	ErrInterrupted    = errors.New("stream_interrupted")
)

type StreamError struct{ Code, Message string }

func (e *StreamError) Error() string { return e.Code + ": " + e.Message }

func Stream(ctx context.Context, from, to, model string, src io.Reader, emit func([]byte) error) (Usage, error) {
	return Converter{}.Stream(ctx, from, to, model, src, emit)
}

// Stream emits complete translated SSE events as soon as they are available.
// Native streams forward the original bytes and only observe usage and errors.
// src should be bound to ctx so cancellation can interrupt a blocked read.
func (c Converter) Stream(ctx context.Context, from, to, model string, src io.Reader, emit func([]byte) error) (Usage, error) {
	return c.ObserveStream(ctx, from, to, model, src, emit, nil)
}

// StreamObservation records usage presence and terminal status independently of emitted frames.
type StreamObservation struct {
	UsageKnown                  bool
	Responses                   ResponsesOutcome
	FirstToken                  func()
	LineLimit, NativeEventLimit int
	// PrefixLimit bounds native setup data held before the first substantive event.
	PrefixLimit int
	// ResponsesEvent can reject a native Responses event before it is sent downstream.
	ResponsesEvent func(map[string]any, ResponsesOutcome, []byte) error
	// ProviderError returns true to abort a Messages or Gemini stream before
	// committing a retryable error. Otherwise the client receives the error.
	ProviderError func(event map[string]any, raw []byte) (abort bool)
	// ChatError checks an error envelope before it is sent or converted. A
	// deferred replay includes the bounded prefix, error event and usage tail.
	ChatError  func(event map[string]any, raw []byte) (abort, replay bool)
	ChatReplay []byte
	// BeginChatTail starts a short read deadline for late usage after chat_failed.
	BeginChatTail func() (stop func())
}

func (c Converter) ObserveStream(ctx context.Context, from, to, model string, src io.Reader, emit func([]byte) error, observed *StreamObservation) (Usage, error) {
	if !valid(from) || !valid(to) {
		return Usage{}, unsupported("protocol")
	}
	native := from == to
	reader := bufio.NewReaderSize(src, 32<<10)
	decoder := streamDecoder{Converter: c, from: from, to: to, seen: map[int64]bool{}, args: map[int64]bool{}}
	if !native && (from == Messages || from == Gemini) {
		decoder.wireUsageFields = usageFields{}
	}
	if observed != nil {
		defer func() {
			observed.UsageKnown = decoder.usage.Fields != 0
			observed.Responses = decoder.outcome
		}()
	}
	writer := streamEncoder{to: to, emit: emit, tools: map[int64]*outputBlock{}, completion: completion{id: newID(), model: model, created: time.Now().Unix()}}
	frame := sseFrame{limit: maxEventBytes}
	if native {
		frame.limit = maxStreamState
		if observed != nil && observed.NativeEventLimit > 0 {
			frame.limit = observed.NativeEventLimit
		}
	}
	lineLimit := frame.limit
	if observed != nil && observed.LineLimit > 0 {
		lineLimit = min(lineLimit, observed.LineLimit)
	}
	watchChat := from == Chat && observed != nil && observed.ChatError != nil
	provider := from == Messages || from == Gemini
	gate := native && observed != nil && observed.PrefixLimit > 0 && (from == Responses || watchChat || provider)
	var prefix, rawFrame []byte
	var emitInitialError bool
	emitRaw := func(raw []byte) error {
		if !gate {
			return emit(raw)
		}
		if len(raw) > frame.limit-len(rawFrame) {
			return ErrEventTooLarge
		}
		rawFrame = append(rawFrame, raw...)
		return nil
	}
	decodeFrame := func(event string, carry bool) error {
		if !carry && frame.fields+frame.trailing+len(frame.data) > frame.limit {
			return ErrEventTooLarge
		}
		var delta streamDelta
		var err error
		if len(frame.data) != 0 {
			delta, err = decoder.decodeEvent(frame.data, event)
		}
		if native && delta.responses != nil && observed != nil && observed.ResponsesEvent != nil {
			if eventErr := observed.ResponsesEvent(delta.responses, decoder.outcome, frame.data); eventErr != nil {
				return eventErr
			}
		}
		if watchChat && delta.chatError != nil {
			abort, replay := observed.ChatError(delta.chatError, frame.data)
			if abort {
				if replay && gate {
					observed.ChatReplay = append(prefix, rawFrame...)
				}
				return err
			}
			emitInitialError = !native
			if native {
				// Native clients receive the error and subsequent frames unchanged.
				err = nil
			}
		}
		if delta.providerError != nil && observed != nil && observed.ProviderError != nil {
			if observed.ProviderError(delta.providerError, frame.data) {
				return err
			}
			emitInitialError = true
		}
		if gate {
			terminal := provider && decoder.done || from == Gemini && decoder.finish != ""
			if !delta.firstToken && !terminal && err == nil && (!watchChat || len(frame.data) == 0) {
				if len(rawFrame) > observed.PrefixLimit-len(prefix) {
					return ErrPrefixTooLarge
				}
				prefix = append(prefix, rawFrame...)
				rawFrame = rawFrame[:0]
				return nil
			}
			if err != nil && !decoder.outcome.Terminal && !emitInitialError {
				return err
			}
			gate = false
			if len(prefix) != 0 {
				if err := emit(prefix); err != nil {
					return err
				}
			}
			if err := emit(rawFrame); err != nil {
				return err
			}
			prefix, rawFrame = nil, nil
		}
		if delta.firstToken && observed != nil && observed.FirstToken != nil && (err == nil || native && decoder.outcome.Terminal) {
			observed.FirstToken()
		}
		if err != nil || native || len(frame.data) == 0 {
			return err
		}
		if !writer.started && decoder.id != "" {
			writer.id = decoder.id
		}
		writer.usage = decoder.wireUsage
		writer.usageKnown = decoder.usage.Fields != 0
		// A Messages setup event carries metadata but no content. Delay the
		// converted opening event until content or successful completion.
		if from == Messages && delta.start && !delta.firstToken {
			return nil
		}
		return writer.accept(delta)
	}
	fail := func(err error, nextLine []byte) (Usage, error) {
		if !native {
			err = writer.fail(err, emitInitialError)
		}
		var failure *StreamError
		if from == Chat && observed != nil && observed.BeginChatTail != nil && errors.As(err, &failure) && failure.Code == "chat_failed" {
			if stop := observed.BeginChatTail(); stop != nil {
				defer stop()
			}
			var replay *[]byte
			if observed.ChatReplay != nil {
				replay = &observed.ChatReplay
			}
			decoder.readChatTail(reader, nextLine, replay)
		}
		return decoder.usage, err
	}
	var trailingRaw []byte
	flushTrailing := func() error {
		if len(trailingRaw) == 0 {
			return nil
		}
		err := emitRaw(trailingRaw)
		trailingRaw = nil
		return err
	}
	for {
		if err := ctx.Err(); err != nil {
			return decoder.usage, err
		}
		line, readErr := readSSELine(reader, lineLimit)
		if readErr != nil && readErr != io.EOF {
			if err := ctx.Err(); err != nil {
				return decoder.usage, err
			}
			if !native && !errors.Is(readErr, ErrEventTooLarge) {
				readErr = errors.Join(ErrInterrupted, readErr)
			}
			return fail(readErr, nil)
		}
		if boundary, carry := frame.boundaryBefore(line); boundary {
			if native {
				if !carry {
					if err := flushTrailing(); err != nil {
						return decoder.usage, err
					}
				}
				separator := []byte("\n")
				if frame.lastDataCRLF {
					separator = []byte("\r\n")
				}
				if err := emitRaw(separator); err != nil {
					return decoder.usage, err
				}
			}
			event := frame.effectiveEvent()
			if carry {
				event = frame.event
			}
			if err := decodeFrame(event, carry); err != nil {
				return fail(err, line)
			}
			frame.reset(carry)
			if decoder.done {
				break
			}
		}
		ready, err := frame.feed(line)
		if err != nil {
			return fail(err, nil)
		}
		eof := readErr == io.EOF
		if native {
			// The next data line determines which event owns trailing fields.
			if !ready && !eof && frame.trailing > 0 {
				trailingRaw = append(trailingRaw, line...)
			} else {
				if err := flushTrailing(); err != nil {
					return decoder.usage, err
				}
				if len(line) > 0 {
					if err := emitRaw(bytes.Clone(line)); err != nil {
						return decoder.usage, err
					}
				}
			}
		}
		if !ready && !eof && (native || !bytes.Equal(frame.data, []byte("[DONE]"))) {
			continue
		}
		if err := decodeFrame(frame.effectiveEvent(), false); err != nil {
			return fail(err, nil)
		}
		frame.reset(false)
		if decoder.done || eof {
			break
		}
	}
	if gate {
		return decoder.usage, ErrInterrupted
	}
	if decoder.finish == "" {
		if native {
			return decoder.usage, ErrInterrupted
		}
		return decoder.usage, writer.fail(ErrInterrupted, false)
	}
	if native {
		return decoder.usage, nil
	}
	return decoder.usage, writer.complete(decoder.finish)
}

// readChatTail retains only usage from the error tail, without forwarding it
// downstream or allowing it to rewrite the original error.
func (d *streamDecoder) readChatTail(reader *bufio.Reader, nextLine []byte, replay *[]byte) {
	const maxTailBytes = 64 << 10
	frame := sseFrame{limit: maxTailBytes}
	observe := func() {
		if event, err := decode(frame.data); err == nil {
			d.usage = d.usageObserver.Observe(Chat, event)
		}
	}
	for remaining := maxTailBytes; remaining > 0; {
		var err error
		line := nextLine
		nextLine = nil
		if len(line) == 0 {
			line, err = readSSELine(reader, remaining)
		}
		if err != nil && err != io.EOF {
			return
		}
		remaining -= len(line)
		if remaining < 0 {
			return
		}
		if boundary, carry := frame.boundaryBefore(line); boundary {
			observe()
			frame.reset(carry)
		}
		ready, feedErr := frame.feed(line)
		if feedErr != nil {
			return
		}
		if replay != nil {
			*replay = append(*replay, line...)
		}
		if bytes.Equal(frame.data, []byte("[DONE]")) {
			if replay != nil && err == nil && remaining > 0 {
				// Include the frame separator while the bounded tail deadline is active.
				if separator, _ := reader.Peek(1); bytes.Equal(separator, []byte("\n")) {
					*replay = append(*replay, separator...)
				} else if remaining > 1 && bytes.Equal(separator, []byte("\r")) {
					if separator, _ := reader.Peek(2); bytes.Equal(separator, []byte("\r\n")) {
						*replay = append(*replay, separator...)
					}
				}
			}
			return
		}
		if ready || err == io.EOF {
			observe()
			if err == io.EOF {
				return
			}
			frame.reset(false)
		}
	}
}

type sseFrame struct {
	data                     []byte
	event, trailingEvent     string
	limit, fields, trailing  int
	hasData, hasTrailingName bool
	invalidBoundary          bool
	lastDataCRLF             bool
}

func readSSELine(reader *bufio.Reader, limit int) ([]byte, error) {
	line, err := reader.ReadSlice('\n')
	if !errors.Is(err, bufio.ErrBufferFull) {
		if len(line) > limit {
			return nil, ErrEventTooLarge
		}
		return line, err
	}
	line = bytes.Clone(line)
	for errors.Is(err, bufio.ErrBufferFull) {
		var part []byte
		part, err = reader.ReadSlice('\n')
		if len(line)+len(part) > limit {
			return nil, ErrEventTooLarge
		}
		line = append(line, part...)
	}
	return line, err
}

func (s *sseFrame) reset(carry bool) {
	next := sseFrame{data: s.data[:0], limit: s.limit}
	if carry {
		next.fields, next.event = s.trailing, s.trailingEvent
	}
	*s = next
}

func (s *sseFrame) effectiveEvent() string {
	if s.hasTrailingName {
		return s.trailingEvent
	}
	return s.event
}

func (s *sseFrame) boundaryBefore(line []byte) (boundary, carry bool) {
	if s.invalidBoundary || len(s.data) == 0 || s.data[0] != '{' || s.data[len(s.data)-1] != '}' {
		return false, false
	}
	value, ok := bytes.CutPrefix(line, []byte("data:"))
	if !ok {
		return false, false
	}
	value = bytes.TrimSpace(value)
	startsObject := len(value) > 0 && value[0] == '{'
	if !startsObject && !bytes.Equal(value, []byte("[DONE]")) {
		return false, false
	}
	if !json.Valid(s.data) {
		// A malformed frame must not be reparsed after every new line.
		s.invalidBoundary = true
		return false, false
	}
	return true, startsObject || !s.hasTrailingName
}

func (s *sseFrame) feed(raw []byte) (bool, error) {
	line := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
	if len(line) == 0 {
		return true, nil
	}
	field, value, colon := bytes.Cut(line, []byte(":"))
	value = bytes.TrimSpace(value)
	if string(field) == "data" && colon {
		s.fields += s.trailing
		s.trailing = 0
		s.event = s.effectiveEvent()
		s.hasTrailingName = false
		if s.hasData {
			s.data = append(s.data, '\n')
		}
		s.hasData = true
		s.lastDataCRLF = bytes.HasSuffix(raw, []byte("\r\n"))
		if s.fields+len(s.data)+len(value) > s.limit {
			return false, ErrEventTooLarge
		}
		s.data = append(s.data, value...)
		return false, nil
	}
	if s.hasData {
		s.trailing += len(raw)
		if string(field) == "event" {
			s.trailingEvent, s.hasTrailingName = string(value), true
		}
	} else {
		s.fields += len(raw)
		if string(field) == "event" {
			s.event = string(value)
		}
	}
	if s.trailing > s.limit || s.fields+len(s.data) > s.limit {
		return false, ErrEventTooLarge
	}
	return false, nil
}
