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

func createProxyHandler(crd *config.RestApiCRD, jwtPolicy *policy.JWTAuthPolicy) http.HandlerFunc {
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
			log.Printf("intercept the request before sending to upstream")
			//set upstream URL
			r.SetURL(upstreamURL)
			//strip api context prefix
			relPath := strings.TrimPrefix(r.In.URL.Path, apiContext)
			//append relavant path to upstream base path
			r.Out.URL.Path = joinPaths(upstreamURL.Path, relPath)
			log.Printf("out our set")
		},
	}

	return func(w http.ResponseWriter, r *http.Request) {
		log.Printf("before the policy application")
		//evaluate attached policies
		for _, p := range crd.Spec.Policies {
			if p.Name == "jwt-auth" {
				if err := jwtPolicy.Evaluate(p, r); err != nil {
					http.Error(w, fmt.Sprintf(`{"error": "%s"}`, err.Error()), http.StatusUnauthorized)
					return
				}
			}
			log.Printf("policy applied: %s", p.Name)
		}
		log.Printf("after the policy application")

		//reverse proxy the request to the upstream service
		proxy.ServeHTTP(w, r)
	}
}

// NewRouter constructs the Go 1.22 ServeMux routing table
func NewRouter(crd *config.RestApiCRD, jwtPolicy *policy.JWTAuthPolicy) *http.ServeMux {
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
