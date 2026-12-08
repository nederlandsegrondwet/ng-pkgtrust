// Package api talks to package registries and vulnerability databases.
package api

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"strconv"
	"sync"
	"time"
)

// Response size limits.
const (
	DefaultLimit  int64 = 2 << 20
	PackumentSize int64 = 48 << 20
)

const (
	maxBackoff    = 10 * time.Second
	maxRetryAfter = 30 * time.Second
	// idleConnsPerHost keeps enough warm connections for every worker, so
	// requests to the same registry reuse TLS sessions instead of redialing.
	idleConnsPerHost = 64
)

// ErrNotFound is returned when a resource does not exist (HTTP 404).
var ErrNotFound = errors.New("does not exist")

// StatusError reports an unexpected HTTP status.
type StatusError struct {
	Code int
	URL  string
}

func (e *StatusError) Error() string {
	return fmt.Sprintf("GET %s: unexpected status %d", e.URL, e.Code)
}

// Cache stores response bodies between runs.
type Cache interface {
	Get(key string) ([]byte, bool)
	Put(key string, data []byte) error
}

// Options configure a Client.
type Options struct {
	UserAgent string
	Timeout   time.Duration
	Retries   int
	Backoff   time.Duration
	Cache     Cache
	HTTP      *http.Client
}

// Client is the shared HTTP client used by every service.
type Client struct {
	http      *http.Client
	cache     Cache
	userAgent string
	timeout   time.Duration
	retries   int
	backoff   time.Duration

	mu       sync.Mutex
	inflight map[string]*call
}

// call is a request in progress that identical requests wait on.
type call struct {
	done chan struct{}
	data []byte
	err  error
}

// NewClient returns a Client with sensible defaults for zero options.
func NewClient(opts Options) *Client {
	c := &Client{
		http:      opts.HTTP,
		cache:     opts.Cache,
		userAgent: opts.UserAgent,
		timeout:   opts.Timeout,
		retries:   opts.Retries,
		backoff:   opts.Backoff,
		inflight:  map[string]*call{},
	}
	if c.http == nil {
		c.http = &http.Client{Transport: newTransport()}
	}
	if c.timeout <= 0 {
		c.timeout = 20 * time.Second
	}
	if c.backoff <= 0 {
		c.backoff = 500 * time.Millisecond
	}
	return c
}

func newTransport() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.MaxIdleConnsPerHost = idleConnsPerHost
	t.ForceAttemptHTTP2 = true
	return t
}

// Request describes one HTTP call.
type Request struct {
	Method string
	URL    string
	Body   []byte
	Header http.Header
	Limit  int64
}

// GetJSON fetches url and decodes the JSON body into v.
func (c *Client) GetJSON(ctx context.Context, url string, limit int64, v any) error {
	return c.DoJSON(ctx, Request{Method: http.MethodGet, URL: url, Limit: limit}, v)
}

// PostJSON sends body as JSON to url and decodes the JSON response into v.
func (c *Client) PostJSON(ctx context.Context, url string, body any, limit int64, v any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}
	return c.DoJSON(ctx, Request{Method: http.MethodPost, URL: url, Body: data, Limit: limit}, v)
}

// DoJSON performs req and decodes the JSON response into v.
func (c *Client) DoJSON(ctx context.Context, req Request, v any) error {
	data, err := c.Do(ctx, req)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(data, v); err != nil {
		return fmt.Errorf("decode %s: %w", req.URL, err)
	}
	return nil
}

// Do performs req with caching and retries and returns the response body.
// Identical requests made while one is in flight share its result. The
// returned slice may be shared and must not be modified.
func (c *Client) Do(ctx context.Context, req Request) ([]byte, error) {
	key := cacheKey(req)
	if c.cache != nil {
		if data, ok := c.cache.Get(key); ok {
			return data, nil
		}
	}

	c.mu.Lock()
	if cl, ok := c.inflight[key]; ok {
		c.mu.Unlock()
		select {
		case <-cl.done:
			return cl.data, cl.err
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	cl := &call{done: make(chan struct{})}
	c.inflight[key] = cl
	c.mu.Unlock()

	cl.data, cl.err = c.doWithRetry(ctx, req)
	if cl.err == nil && c.cache != nil {
		_ = c.cache.Put(key, cl.data)
	}
	c.mu.Lock()
	delete(c.inflight, key)
	c.mu.Unlock()
	close(cl.done)
	return cl.data, cl.err
}

func (c *Client) doWithRetry(ctx context.Context, req Request) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		data, wait, err := c.attempt(ctx, req)
		if err == nil {
			return data, nil
		}
		if wait < 0 || attempt >= c.retries {
			return nil, err
		}
		if wait == 0 {
			wait = c.backoffFor(attempt)
		}
		if err := sleep(ctx, wait); err != nil {
			return nil, err
		}
	}
}

// attempt performs one request. A negative wait means the error is final;
// zero means retry with backoff; positive means retry after that delay.
func (c *Client) attempt(ctx context.Context, req Request) ([]byte, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()

	httpReq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, bytes.NewReader(req.Body))
	if err != nil {
		return nil, -1, fmt.Errorf("build request: %w", err)
	}
	for k, vs := range req.Header {
		for _, v := range vs {
			httpReq.Header.Add(k, v)
		}
	}
	httpReq.Header.Set("User-Agent", c.userAgent)
	if httpReq.Header.Get("Accept") == "" {
		httpReq.Header.Set("Accept", "application/json")
	}
	if req.Body != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}

	resp, err := c.http.Do(httpReq)
	if err != nil {
		return nil, -1, fmt.Errorf("%s %s: %w", req.Method, req.URL, err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusOK:
		data, err := readLimited(resp.Body, req.Limit)
		if err != nil {
			return nil, -1, fmt.Errorf("read %s: %w", req.URL, err)
		}
		return data, -1, nil
	case resp.StatusCode == http.StatusNotFound:
		return nil, -1, fmt.Errorf("%s: %w", req.URL, ErrNotFound)
	case resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500:
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
		return nil, retryAfter(resp.Header.Get("Retry-After"), time.Now()), &StatusError{Code: resp.StatusCode, URL: req.URL}
	default:
		return nil, -1, &StatusError{Code: resp.StatusCode, URL: req.URL}
	}
}

func readLimited(r io.Reader, limit int64) ([]byte, error) {
	if limit <= 0 {
		limit = DefaultLimit
	}
	data, err := io.ReadAll(io.LimitReader(r, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("response larger than %d bytes", limit)
	}
	return data, nil
}

// backoffFor returns an exponential backoff with full jitter.
func (c *Client) backoffFor(attempt int) time.Duration {
	ceiling := min(c.backoff<<attempt, maxBackoff)
	return time.Duration(rand.Int64N(int64(ceiling)) + 1) //nolint:gosec // jitter needs no cryptographic randomness
}

// retryAfter parses a Retry-After header given in seconds or as an HTTP date.
func retryAfter(header string, now time.Time) time.Duration {
	if header == "" {
		return 0
	}
	var d time.Duration
	if secs, err := strconv.Atoi(header); err == nil {
		d = time.Duration(secs) * time.Second
	} else if t, err := http.ParseTime(header); err == nil {
		d = t.Sub(now)
	}
	if d <= 0 {
		return 0
	}
	return min(d, maxRetryAfter)
}

func sleep(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

func cacheKey(req Request) string {
	if len(req.Body) == 0 {
		return req.Method + " " + req.URL
	}
	sum := sha256.Sum256(req.Body)
	return req.Method + " " + req.URL + " " + hex.EncodeToString(sum[:])
}
