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

// API config load from the yaml file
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

// global secret key for JWT signing and verification
var jwtSecret = []byte("my-super-secret-key-12345")

// this hanles in-memory policy execution
type PolicyEngine struct{}

func (pe *PolicyEngine) Evaluate(policyName string, r *http.Request) error {
	switch policyName {
	case "jwt-auth":
		return pe.validateJWT(r)
	default:
		return fmt.Errorf("unknown policy: %s", policyName)
	}
}

// validate JWT token from the authorization header of the request(hs256 jwt token)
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

// helper function to combine base path and realtive path
func joinPaths(base, rel string) string {
	base = strings.TrimSuffix(base, "/")
	rel = strings.TrimPrefix(rel, "/")
	if base == "" {
		return "/" + rel
	}
	return base + "/" + rel
}

func createProxyHandler(resource RestApiCRD, engine *PolicyEngine) http.HandlerFunc {
	targetURL, err := url.Parse(resource.Spec.Upstream.Main.URL)
	if err != nil {
		log.Fatalf("Invalid upstream URL %s: %v", resource.Spec.Upstream.Main.URL, err)
	}

	apiContext := strings.TrimSuffix(resource.Spec.Context, "/")

	proxy := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			//set upstream URL
			pr.SetURL(targetURL)

			//strip api context prefix
			relPath := strings.TrimPrefix(pr.In.URL.Path, apiContext)

			//append relavant path to upstream base path
			pr.Out.URL.Path = joinPaths(targetURL.Path, relPath)
			//pr.Out.Host = targetURL.Host

		},
		Transport: &http.Transport{
			MaxIdleConns:        2000,
			MaxIdleConnsPerHost: 2000,
			IdleConnTimeout:     90 * time.Second,
		},
	}

	return func(w http.ResponseWriter, r *http.Request) {
		//  in process policy execution phase
		for _, policy := range resource.Spec.Policies {
			if err := engine.Evaluate(policy.Name, r); err != nil {
				http.Error(w, fmt.Sprintf(`{"error": "%s"}`, err.Error()), http.StatusUnauthorized)
				return
			}
		}

		// reverse proxy execution if the poly pass to upstream
		proxy.ServeHTTP(w, r)
	}
}

func main() {
	file, err := os.ReadFile("api.yaml")
	if err != nil {
		log.Fatalf("Failed to read api.yaml: %v", err)
	}

	var config RestApiCRD
	if err := yaml.Unmarshal(file, &config); err != nil {
		log.Fatalf("Failed to parse YAML: %v", err)
	}

	engine := &PolicyEngine{}
	mux := http.NewServeMux()
	handler := createProxyHandler(config, engine)

	for _, op := range config.Spec.Operations {
		fullPath := joinPaths(config.Spec.Context, op.Path)
		pattern := fmt.Sprintf("%s %s", op.Method, fullPath)

		log.Printf("Registering route: %s -> %s ", pattern, config.Spec.Upstream.Main.URL)
		mux.HandleFunc(pattern, handler)
	}

	log.Printf("Starting Policy-Enabled Gateway [%s] on :8080", config.Metadata.Name)
	if err := http.ListenAndServe(":8080", mux); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
