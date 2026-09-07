package main

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

func main() {
	keyBytes, err := os.ReadFile("certs/private.pem")
	if err != nil {
		log.Fatalf("Failed to read private key: %v", err)
	}

	privateKey, err := jwt.ParseRSAPrivateKeyFromPEM(keyBytes)
	if err != nil {
		log.Fatalf("Failed to parse private key: %v", err)
	}

	claims := jwt.MapClaims{
		"sub":  "user-12345",
		"name": "Jane Doe",
		"role": "admin",
		"iss":  "https://auth.example.com",
		"exp":  time.Now().Add(1 * time.Hour).Unix(),
	}

	token := jwt.NewWithClaims(jwt.SigningMethodRS256, claims)
	tokenString, err := token.SignedString(privateKey)
	if err != nil {
		log.Fatalf("Failed to sign token: %v", err)
	}

	fmt.Println(tokenString)
}