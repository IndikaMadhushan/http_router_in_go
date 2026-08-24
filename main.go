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

type Resource struct {
	Path     string   `yaml:"path"`
	Method   string   `yaml:"method"`
	Upstream string   `yaml:"upstream"`
	Policies []string `yaml:"policies"`
}

type APIConfig struct {
	Name      string     `yaml:"name"`
	Version   string     `yaml:"version"`
	Resources []Resource `yaml:"resources"`
}

// global secret key for JWT signing and verification
var jwtSecret = []byte("my-secret-key-for-gateway-123456")

type PolicyEngine struct{}

func (pe *PolicyEngine) Evaluate(policyName string, r *http.Request) error {
	switch policyName {
	case "jwt-auth":
		return pe.validateJWT(r)
	default:
		return fmt.Errorf("unknown policy: %s", policyName)
	}
}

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

	//  verify the signature using the secret key.

	mac := hmac.New(sha256.New, jwtSecret)
	mac.Write([]byte(header + "." + payload))
	expectedSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	if !hmac.Equal([]byte(expectedSig), []byte(signature)) {
		return errors.New("invalid JWT signature")
	}

	return nil
}

func createProxyHandler(resource Resource, engine *PolicyEngine) http.HandlerFunc {
	targetURL, err := url.Parse(resource.Upstream)
	if err != nil {
		log.Fatalf("Invalid upstream URL %s: %v", resource.Upstream, err)
	}

	proxy := httputil.NewSingleHostReverseProxy(targetURL)

	proxy.Transport = &http.Transport{
		MaxIdleConns:        2000,
		MaxIdleConnsPerHost: 2000,
		IdleConnTimeout:     90 * time.Second,
	}

	return func(w http.ResponseWriter, r *http.Request) {
		// 1. Evaluate attached policies
		for _, policyName := range resource.Policies {
			if err := engine.Evaluate(policyName, r); err != nil {
				http.Error(w, fmt.Sprintf(`{"error": "%s"}`, err.Error()), http.StatusUnauthorized)
				return
			}
		}

		// 2. Proxy request if all policies pass
		proxy.ServeHTTP(w, r)
	}
}

func main() {
	file, err := os.ReadFile("api.yaml")
	if err != nil {
		log.Fatalf("Failed to read api.yaml: %v", err)
	}

	var config APIConfig
	if err := yaml.Unmarshal(file, &config); err != nil {
		log.Fatalf("Failed to parse YAML: %v", err)
	}

	engine := &PolicyEngine{}
	mux := http.NewServeMux()

	for _, res := range config.Resources {
		pattern := fmt.Sprintf("%s %s", res.Method, res.Path)
		log.Printf("Registering route: %s -> %s (Policies: %v)", pattern, res.Upstream, res.Policies)
		mux.HandleFunc(pattern, createProxyHandler(res, engine))
	}

	log.Printf("Starting Policy-Enabled Gateway [%s v%s] on :8080", config.Name, config.Version)
	if err := http.ListenAndServe(":8080", mux); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
