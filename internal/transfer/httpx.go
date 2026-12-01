package transfer

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Target is a storage node plus a capability token issued by the Hub.
type Target struct {
	BaseURL string
	Token   string
	Client  *http.Client // optional
}

// Progress is reported after every completed chunk.
type Progress struct {
	Chunks      int
	TotalChunks int
	Bytes       int64
	TotalBytes  int64
}

// Options tunes a transfer. The zero value is usable.
type Options struct {
	Parallel   int           // concurrent chunk requests (default 4)
	Retries    int           // retries per request on network/5xx/429 (default 3)
	Backoff    time.Duration // first retry delay, doubled each time (default 200ms)
	OnProgress func(Progress)
}

func (o Options) withDefaults() Options {
	if o.Parallel <= 0 {
		o.Parallel = 4
	}
	if o.Retries < 0 {
		o.Retries = 0
	} else if o.Retries == 0 {
		o.Retries = 3
	}
	if o.Backoff <= 0 {
		o.Backoff = 200 * time.Millisecond
	}
	return o
}

// HTTPError is returned for non-retryable (or exhausted) HTTP failures.
type HTTPError struct {
	Status int
	Msg    string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("transfer: storage returned %d: %s", e.Status, e.Msg)
}

// checkBase refuses plain HTTP except to loopback, mirroring the client rule.
func checkBase(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.User != nil {
		return fmt.Errorf("transfer: invalid storage URL")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		h := u.Hostname()
		if h == "localhost" {
			return nil
		}
		if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("transfer: refusing insecure storage URL %q (https required except on localhost)", u.Scheme+"://"+u.Host)
}

func (t Target) client() *http.Client {
	if t.Client != nil {
		return t.Client
	}
	return &http.Client{
		Timeout: 2 * time.Minute,
		// Never follow redirects: they could leak the bearer token or
		// downgrade the transport.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func (t Target) path(id, suffix string) string {
	return strings.TrimRight(t.BaseURL, "/") + "/v1/blobs/" + id + suffix
}

// call performs one logical request with retries. Non-2xx responses other than
// 429/5xx are returned immediately as *HTTPError.
func (t Target) call(ctx context.Context, o Options, method, full string, body []byte, maxResp int64) ([]byte, error) {
	var last error
	for attempt := 0; attempt <= o.Retries; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(o.Backoff << (attempt - 1)):
			}
		}
		req, err := http.NewRequestWithContext(ctx, method, full, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+t.Token)
		if body != nil {
			req.Header.Set("Content-Type", "application/octet-stream")
		}
		resp, err := t.client().Do(req)
		if err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			last = err
			continue
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxResp+1))
		resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if rerr != nil {
				last = rerr
				continue
			}
			if int64(len(data)) > maxResp {
				return nil, fmt.Errorf("%w: response larger than expected", ErrIntegrity)
			}
			return data, nil
		}
		he := &HTTPError{Status: resp.StatusCode, Msg: errMsg(data)}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			last = he
			continue
		}
		return nil, he
	}
	return nil, fmt.Errorf("transfer: giving up after %d attempts: %w", o.Retries+1, last)
}

func errMsg(data []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(data, &e) == nil && e.Error != "" {
		return e.Error
	}
	s := string(data)
	if len(s) > 120 {
		s = s[:120]
	}
	return strings.TrimSpace(s)
}

// runPool runs fn for every item with bounded parallelism and stops on the
// first error or when ctx is cancelled.
func runPool(parent context.Context, n int, items []int, fn func(context.Context, int) error) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	ch := make(chan int)
	var (
		wg    sync.WaitGroup
		once  sync.Once
		first error
	)
	for w := 0; w < n; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range ch {
				if ctx.Err() != nil {
					continue
				}
				if err := fn(ctx, i); err != nil {
					once.Do(func() { first = err; cancel() })
				}
			}
		}()
	}
feed:
	for _, it := range items {
		select {
		case ch <- it:
		case <-ctx.Done():
			break feed
		}
	}
	close(ch)
	wg.Wait()
	if first != nil {
		return first
	}
	return parent.Err()
}

// tracker serialises progress callbacks.
type tracker struct {
	mu sync.Mutex
	p  Progress
	cb func(Progress)
}

func (t *tracker) add(bytes int64) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.p.Chunks++
	t.p.Bytes += bytes
	if t.cb != nil {
		t.cb(t.p)
	}
}
