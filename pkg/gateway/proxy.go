package gateway

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"go-gateway/pkg/config"
	"go-gateway/pkg/policy"
)

func joinPaths(base, rel string) string {
	base = strings.TrimSuffix(base, "/")
	rel = strings.TrimPrefix(rel, "/")
	if base == "" {
		return "/" + rel
	}
	return base + "/" + rel
}

func createProxyHandler(crd *config.RestApiCRD, jwtPolicy *policy.JwtAuthPolicy) http.HandlerFunc {
	upstreamURL, err := url.Parse(crd.Spec.Upstream.Main.URL)
	if err != nil {
		log.Fatalf("Invalid upstream URL %s: %v", crd.Spec.Upstream.Main.URL, err)
	}

	apiContext := strings.TrimSuffix(crd.Spec.Context, "/")

	proxy := &httputil.ReverseProxy{
		Transport: &http.Transport{
			MaxIdleConns:        2000,
			MaxIdleConnsPerHost: 1000,
			IdleConnTimeout:     90 * time.Second,
		},
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(upstreamURL)
			relPath := strings.TrimPrefix(r.In.URL.Path, apiContext)
			r.Out.URL.Path = joinPaths(upstreamURL.Path, relPath)
			r.Out.URL.RawQuery = r.In.URL.RawQuery
		},
	}

	return func(w http.ResponseWriter, r *http.Request) {
		reqCtx := policy.NewRequestHeaderContext(crd.Metadata.Name, crd.Spec.DisplayName, r)

		for _, p := range crd.Spec.Policies {
			if p.Name == "jwt-auth" {
				action := jwtPolicy.OnRequestHeaders(r.Context(), reqCtx, p.Params)

				switch act := action.(type) {
				case policy.ImmediateResponse:
					for k, v := range act.Headers {
						w.Header().Set(k, v)
					}
					w.WriteHeader(act.StatusCode)
					w.Write(act.Body)
					return

				case policy.UpstreamRequestHeaderModifications:
					for _, name := range act.HeadersToRemove {
						r.Header.Del(name)
					}
					for name, val := range act.HeadersToSet {
						r.Header.Set(name, val)
					}
				}
			}
		}

		proxy.ServeHTTP(w, r)
	}
}

func NewRouter(crd *config.RestApiCRD, jwtPolicy *policy.JwtAuthPolicy) *http.ServeMux {
	mux := http.NewServeMux()
	handler := createProxyHandler(crd, jwtPolicy)
	apiContext := strings.TrimSuffix(crd.Spec.Context, "/")

	for _, op := range crd.Spec.Operations {
		fullPath := joinPaths(apiContext, op.Path)
		pattern := fmt.Sprintf("%s %s", op.Method, fullPath)

		log.Printf("Registering route: %s -> %s", pattern, crd.Spec.Upstream.Main.URL)
		mux.HandleFunc(pattern, handler)
	}

	return mux
}
