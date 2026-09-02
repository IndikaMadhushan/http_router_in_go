package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// CRD Struct Definitions
type PolicyConfig struct {
	Name    string `yaml:"name"`
	Version string `yaml:"version"`
}

type Operation struct {
	Method string `yaml:"method"`
	Path   string `yaml:"path"`
}

type RestApiCRD struct {
	APIVersion string `yaml:"apiVersion"`
	Kind       string `yaml:"kind"`
	Metadata   struct {
		Name string `yaml:"name"`
	} `yaml:"metadata"`
	Spec struct {
		DisplayName string `yaml:"displayName"`
		Version     string `yaml:"version"`
		Context     string `yaml:"context"`
		Upstream    struct {
			Main struct {
				URL string `yaml:"url"`
			} `yaml:"main"`
		} `yaml:"upstream"`
		Policies   []PolicyConfig `yaml:"policies"`
		Operations []Operation    `yaml:"operations"`
	} `yaml:"spec"`
}

// Global Secret Key for JWT Verification
var jwtSecret = []byte("my-super-secret-key-12345")

// PolicyEngine handles in-memory policy execution
type PolicyEngine struct{}

func (pe *PolicyEngine) Evaluate(policyName string, r *http.Request) error {
	switch policyName {
	case "jwt-auth":
		return pe.validateJWT(r)
	default:
		return fmt.Errorf("unknown policy: %s", policyName)
	}
}

// validateJWT parses and verifies HS256 JWT tokens
func (pe *PolicyEngine) validateJWT(r *http.Request) error {
	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		return errors.New("missing Authorization header")
	}

	parts := strings.Split(authHeader, " ")
	if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
		return errors.New("invalid Authorization header format")
	}

	tokenStr := parts[1]
	jwtParts := strings.Split(tokenStr, ".")
	if len(jwtParts) != 3 {
		return errors.New("invalid JWT structure")
	}

	header, payload, signature := jwtParts[0], jwtParts[1], jwtParts[2]

	// Recompute HMAC-SHA256 signature
	mac := hmac.New(sha256.New, jwtSecret)
	mac.Write([]byte(header + "." + payload))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(expectedSig), []byte(signature)) {
		return errors.New("invalid JWT signature")
	}

	return nil
}

// Helper to combine base path and relative path
func joinPaths(base, rel string) string {
	base = strings.TrimSuffix(base, "/")
	rel = strings.TrimPrefix(rel, "/")
	if base == "" {
		return "/" + rel
	}
	return base + "/" + rel
}

func createProxyHandler(crd RestApiCRD, engine *PolicyEngine) http.HandlerFunc {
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
			// 1. Set the target upstream host and scheme
			r.SetURL(upstreamURL)

			// 2. Strip API context prefix ( /api/v1/users -> /users)
			relPath := strings.TrimPrefix(r.In.URL.Path, apiContext)

			// 3. Append relative path to upstream base path
			r.Out.URL.Path = joinPaths(upstreamURL.Path, relPath)
		},
	}

	return func(w http.ResponseWriter, r *http.Request) {
		// 1. In-process Policy Execution Phase
		for _, policy := range crd.Spec.Policies {
			if err := engine.Evaluate(policy.Name, r); err != nil {
				http.Error(w, fmt.Sprintf(`{"error": "%s"}`, err.Error()), http.StatusUnauthorized)
				return
			}
		}

		// 2. Reverse Proxy Execution (Upstream Call)
		proxy.ServeHTTP(w, r)
	}
}

func main() {
	file, err := os.ReadFile("api.yaml")
	if err != nil {
		log.Fatalf("Failed to read api.yaml: %v", err)
	}

	var crd RestApiCRD
	if err := yaml.Unmarshal(file, &crd); err != nil {
		log.Fatalf("Failed to parse CRD YAML: %v", err)
	}

	engine := &PolicyEngine{}
	mux := http.NewServeMux()
	handler := createProxyHandler(crd, engine)

	apiContext := strings.TrimSuffix(crd.Spec.Context, "/")

	// Register all 8 operations dynamically using "METHOD /context/path"
	for _, op := range crd.Spec.Operations {
		fullPath := joinPaths(apiContext, op.Path)
		pattern := fmt.Sprintf("%s %s", op.Method, fullPath)

		log.Printf("Registering route: %s -> %s", pattern, crd.Spec.Upstream.Main.URL)
		mux.HandleFunc(pattern, handler)
	}

	log.Printf("Starting CRD Gateway [%s] on :8080", crd.Metadata.Name)
	if err := http.ListenAndServe(":8080", mux); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
