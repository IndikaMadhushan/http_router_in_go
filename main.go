package main

import (
	"log"
	"net/http"

	"go-gateway/pkg/config"
	"go-gateway/pkg/gateway"
	"go-gateway/pkg/policy"
)

func main() {
	// 1. Read API Configuration
	crd, err := config.LoadConfig("api.yaml")
	if err != nil {
		log.Fatalf("Initialization failed: %v", err)
	}

	// 2. Initialize Policy Engine
	jwtSecret := []byte("my-super-secret-key-12345")
	jwtPolicy := policy.NewJWTAuthPolicy(jwtSecret)

	// 3. Construct Gateway Router
	mux := gateway.NewRouter(crd, jwtPolicy)

	// 4. Start Server
	log.Printf("Starting Gateway [%s] on :8080", crd.Metadata.Name)
	if err := http.ListenAndServe(":8080", mux); err != nil {
		log.Fatalf("Server failed: %v", err)
	}
}
