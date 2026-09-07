package main

import (
	"log"
	"net/http"

	"go-gateway/pkg/config"
	"go-gateway/pkg/gateway"
	"go-gateway/pkg/policy"
)

func main() {
	// 1. Read API specification
	crd, err := config.LoadConfig("api.yaml")
	if err != nil {
		log.Fatalf("Initialization failed: %v", err)
	}

	// 2. Instantiate WSO2 Policy via SDK factory entry point
	pol, err := policy.GetPolicy(
		policy.PolicyMetadata{Name: "jwt-auth", Version: "v1"},
		map[string]interface{}{"cacheMaxSize": 100000},
	)
	if err != nil {
		log.Fatalf("Failed to initialize policy engine: %v", err)
	}

	jwtPolicy, ok := pol.(*policy.JwtAuthPolicy)
	if !ok {
		log.Fatalf("Failed to assert policy type")
	}

	// 3. Build Go 1.22 Router
	mux := gateway.NewRouter(crd, jwtPolicy)

	// 4. Start Gateway Server
	log.Printf("Starting WSO2 Gateway [%s] on :8080...", crd.Metadata.Name)
	if err := http.ListenAndServe(":8080", mux); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}