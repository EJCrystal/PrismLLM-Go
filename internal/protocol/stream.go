package protocol

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"time"
)

const maxEventBytes = 1 << 20
const maxStreamState = 32 << 20

var (
	ErrEventTooLarge = errors.New("upstream_event_too_large")
	ErrInterrupted   = errors.New("stream_interrupted")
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
	if !valid(from) || !valid(to) {
		return Usage{}, unsupported("protocol")
	}
	native := from == to
	reader := bufio.NewReaderSize(src, 32<<10)
	decoder := streamDecoder{Converter: c, from: from, to: to, fields: usageFields{}, seen: map[int64]bool{}, args: map[int64]bool{}}
	writer := streamEncoder{to: to, emit: emit, tools: map[int64]*outputBlock{}, completion: completion{id: newID(), model: model, created: time.Now().Unix()}}
	var frame sseFrame
	for {
		if err := ctx.Err(); err != nil {
			return decoder.usage, err
		}
		line, readErr := reader.ReadSlice('\n')
		if native && len(line) > 0 {
			// Raw fragments may refer to the bufio reader's reusable storage.
			if err := emit(bytes.Clone(line)); err != nil {
				return decoder.usage, err
			}
		}
		if errors.Is(readErr, bufio.ErrBufferFull) {
			if err := frame.grow(line, native); err != nil {
				return decoder.usage, writer.fail(err)
			}
			continue
		}
		if readErr != nil && readErr != io.EOF {
			if err := ctx.Err(); err != nil {
				return decoder.usage, err
			}
			if native {
				return decoder.usage, readErr
			}
			return decoder.usage, writer.fail(errors.Join(ErrInterrupted, readErr))
		}
		ready, err := frame.feed(line, native)
		if err != nil {
			return decoder.usage, writer.fail(err)
		}
		eof := readErr == io.EOF
		if !ready && !eof {
			continue
		}
		if len(frame.data) > 0 && !frame.skip {
			delta, err := decoder.decodeEvent(frame.data, frame.event)
			if err != nil {
				if native {
					return decoder.usage, err
				}
				return decoder.usage, writer.fail(err)
			}
			if !native {
				if !writer.started && decoder.id != "" {
					writer.id = decoder.id
				}
				writer.usage = decoder.usage
				writer.usageKnown = len(decoder.fields) > 0
				if err := writer.accept(delta); err != nil {
					return decoder.usage, err
				}
			}
		}
		frame.reset()
		if decoder.done || eof {
			break
		}
	}
	if decoder.finish == "" {
		if native {
			return decoder.usage, ErrInterrupted
		}
		return decoder.usage, writer.fail(ErrInterrupted)
	}
	if native {
		return decoder.usage, nil
	}
	return decoder.usage, writer.complete(decoder.finish)
}

type sseFrame struct {
	partial, data []byte
	event         string
	skip          bool
}

func (s *sseFrame) reset() {
	s.partial = s.partial[:0]
	s.data = s.data[:0]
	s.event = ""
	s.skip = false
}
func (s *sseFrame) grow(chunk []byte, native bool) error {
	if s.skip {
		return nil
	}
	if len(s.partial)+len(chunk) > maxEventBytes+16 {
		if !native {
			return ErrEventTooLarge
		}
		if len(s.partial)+len(chunk) > maxStreamState {
			s.skip = true
			return nil
		}
	}
	s.partial = append(s.partial, chunk...)
	return nil
}
func (s *sseFrame) feed(line []byte, native bool) (bool, error) {
	if len(s.partial) > 0 {
		if err := s.grow(line, native); err != nil {
			return false, err
		}
		line = s.partial
		s.partial = s.partial[:0]
	}
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return true, nil
	}
	if s.skip {
		return false, nil
	}
	field, value, ok := bytes.Cut(line, []byte(":"))
	if !ok {
		return false, nil
	}
	value = bytes.TrimSpace(value)
	switch string(field) {
	case "event":
		s.event = string(value)
	case "data":
		if len(s.data) > 0 {
			s.data = append(s.data, '\n')
		}
		size := len(s.data) + len(value)
		if !native && size > maxEventBytes {
			return false, ErrEventTooLarge
		}
		if native && size > maxStreamState {
			s.skip = true
			return false, nil
		}
		s.data = append(s.data, value...)
		// Native clients need the blank line after [DONE] to dispatch the event.
		if !native && bytes.Equal(s.data, []byte("[DONE]")) {
			return true, nil
		}
	}
	return false, nil
}
