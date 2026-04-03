package sherlock

import (
	"errors"
	"io"
	"sync"
)

type detectResult struct {
	meta map[string][]string
	err  error
}

// StreamDetector incrementally accepts chunks and produces metadata once closed.
// It implements io.WriteCloser and wraps ReaderDetect behind a pipe.
type StreamDetector struct {
	writer *io.PipeWriter

	closeOnce sync.Once
	closeErr  error

	resultCh  chan detectResult
	resultMu  sync.Mutex
	result    detectResult
	hasResult bool
}

func NewStreamDetector() *StreamDetector {
	reader, writer := io.Pipe()
	d := &StreamDetector{
		writer:   writer,
		resultCh: make(chan detectResult, 1),
	}

	go func() {
		meta, err := ReaderDetect(reader)
		d.resultCh <- detectResult{meta: meta, err: err}
		close(d.resultCh)
		_ = reader.Close()
	}()

	return d
}

func (d *StreamDetector) Write(p []byte) (int, error) {
	if d == nil || d.writer == nil {
		return 0, errors.New("nil stream detector")
	}

	return d.writer.Write(p)
}

func (d *StreamDetector) Close() error {
	if d == nil || d.writer == nil {
		return errors.New("nil stream detector")
	}

	d.closeOnce.Do(func() {
		d.closeErr = d.writer.Close()
	})

	return d.closeErr
}

func (d *StreamDetector) Result() (map[string][]string, error) {
	if d == nil {
		return nil, errors.New("nil stream detector")
	}

	d.resultMu.Lock()
	if d.hasResult {
		meta := d.result.meta
		err := d.result.err
		d.resultMu.Unlock()
		return meta, err
	}
	d.resultMu.Unlock()

	result, ok := <-d.resultCh
	if !ok {
		return nil, errors.New("stream detector closed without result")
	}

	d.resultMu.Lock()
	d.result = result
	d.hasResult = true
	d.resultMu.Unlock()

	return result.meta, result.err
}

func (d *StreamDetector) CloseAndResult() (map[string][]string, error) {
	if err := d.Close(); err != nil {
		return nil, err
	}

	return d.Result()
}
