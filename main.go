// main.go
package main

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

type Resource struct {
	Path     string `yaml:"path"`
	Method   string `yaml:"method"`
	Upstream string `yaml:"upstream"`
}

type APIConfig struct {
	Name      string     `yaml:"name"`
	Version   string     `yaml:"version"`
	Resources []Resource `yaml:"resources"`
}

func createProxyHandler(upstream string) http.HandlerFunc {
	targetURL, err := url.Parse(upstream)
	if err != nil {
		log.Fatalf("Invalid upstream URL %s: %v", upstream, err)
	}

	proxy := httputil.NewSingleHostReverseProxy(targetURL)

	// Tune HTTP Transport connection pooling for high throughput
	proxy.Transport = &http.Transport{
		MaxIdleConns:        2000,
		MaxIdleConnsPerHost: 1000,
		IdleConnTimeout:     90 * time.Second,
	}

	return func(w http.ResponseWriter, r *http.Request) {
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

	mux := http.NewServeMux()

	for _, res := range config.Resources {
		pattern := fmt.Sprintf("%s %s", res.Method, res.Path)
		log.Printf("Registering route: %s -> %s", pattern, res.Upstream)
		mux.HandleFunc(pattern, createProxyHandler(res.Upstream))
	}

	log.Printf("Starting Core Proxy Gateway [%s v%s] on :8080", config.Name, config.Version)
	if err := http.ListenAndServe(":8080", mux); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
