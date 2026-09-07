package policy

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

type PolicyMetadata struct {
	Name    string
	Version string
}

type HeaderMode int
type BodyMode int

const (
	HeaderModeProcess HeaderMode = iota
	HeaderModeSkip
)

const (
	BodyModeProcess BodyMode = iota
	BodyModeSkip
)

type ProcessingMode struct {
	RequestHeaderMode  HeaderMode
	RequestBodyMode    BodyMode
	ResponseHeaderMode HeaderMode
	ResponseBodyMode   BodyMode
}

type Policy interface {
	Mode() ProcessingMode
}

type AuthContext struct {
	Authenticated   bool
	AuthType        string
	Subject         string
	Issuer          string
	Audience        []string
	Scopes          map[string]bool
	Properties      map[string]string
	TypedProperties map[string]interface{}
	TokenId         string
	CredentialID    string
	Previous        *AuthContext
}

type SharedContext struct {
	AuthContext *AuthContext
}

type HeaderMap map[string][]string

func (h HeaderMap) Get(key string) []string {
	return h[http.CanonicalHeaderKey(key)]
}

type RequestHeaderContext struct {
	APIId             string
	APIName           string
	SharedContext     *SharedContext
	downstreamHeaders HeaderMap
}

func NewRequestHeaderContext(apiId, apiName string, req *http.Request) *RequestHeaderContext {
	hm := make(HeaderMap)
	for k, v := range req.Header {
		hm[http.CanonicalHeaderKey(k)] = v
	}
	return &RequestHeaderContext{
		APIId:             apiId,
		APIName:           apiName,
		SharedContext:     &SharedContext{},
		downstreamHeaders: hm,
	}
}

func (r *RequestHeaderContext) DownstreamHeaders() HeaderMap {
	return r.downstreamHeaders
}

type RequestHeaderAction interface{}

type UpstreamRequestHeaderModifications struct {
	HeadersToSet    map[string]string
	HeadersToRemove []string
}

type ImmediateResponse struct {
	StatusCode int
	Headers    map[string]string
	Body       []byte
}

type EvictionPolicy int

const (
	LRUEvictionPolicy EvictionPolicy = iota
)

type CacheKey struct {
	Key string
}

type cacheEntry[V any] struct {
	value     V
	expiresAt time.Time
}

type InMemoryCache[V any] struct {
	mu      sync.RWMutex
	store   map[string]cacheEntry[V]
	maxSize int
}

func NewInMemoryCache[V any](name string, maxSize int, ttl time.Duration, policy EvictionPolicy, logger *slog.Logger) *InMemoryCache[V] {
	return &InMemoryCache[V]{
		store:   make(map[string]cacheEntry[V]),
		maxSize: maxSize,
	}
}

func (c *InMemoryCache[V]) Get(ctx context.Context, key CacheKey) (V, bool) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	entry, found := c.store[key.Key]
	if !found {
		var zero V
		return zero, false
	}
	return entry.value, true
}

func (c *InMemoryCache[V]) Set(ctx context.Context, key CacheKey, value V) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.store) >= c.maxSize {
		for k := range c.store {
			delete(c.store, k)
			break
		}
	}
	c.store[key.Key] = cacheEntry[V]{value: value}
	return nil
}

func (c *InMemoryCache[V]) Delete(ctx context.Context, key CacheKey) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.store, key.Key)
	return nil
}