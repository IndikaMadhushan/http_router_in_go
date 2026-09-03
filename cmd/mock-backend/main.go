package main

import (
	"fmt"
	"log"
	"net/http"
)

func jsonResponse(w http.ResponseWriter, r *http.Request, statusCode int, message string) {
	// Log injected claim headers from the WSO2 JWT Policy
	log.Printf("got")
	log.Printf("[%s %s] Injected Headers -> X-User-Id: %q, X-User-Name: %q, X-Is-Admin: %q, x-forwarded-authorization: %q",
		r.Method, r.URL.Path,
		r.Header.Get("X-User-Id"),
		r.Header.Get("X-User-Name"),
		r.Header.Get("X-Is-Admin"),
		r.Header.Get("x-forwarded-authorization"),
	)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(statusCode)
	fmt.Fprintln(w, message)
}

func main() {
	mux := http.NewServeMux()

	// GET /users
	mux.HandleFunc("GET /users", func(w http.ResponseWriter, r *http.Request) {
		log.Printf("got 1")
		jsonResponse(w, r, http.StatusOK, `{"status":"success","resource":"users","action":"list_users","data":[{"id":1,"name":"Alice"}]}`)
	})

	// POST /users
	mux.HandleFunc("POST /users", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, r, http.StatusCreated, `{"status":"success","resource":"users","action":"create_user","message":"User created successfully"}`)
	})

	// GET /products
	mux.HandleFunc("GET /products", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, r, http.StatusOK, `{"status":"success","resource":"products","action":"list_products","data":[{"id":101,"name":"Laptop"}]}`)
	})

	// GET /products/{id}
	mux.HandleFunc("GET /products/{id}", func(w http.ResponseWriter, r *http.Request) {
		productID := r.PathValue("id")
		jsonResponse(w, r, http.StatusOK, fmt.Sprintf(`{"status":"success","resource":"products","action":"get_product","product_id":"%s"}`, productID))
	})

	// GET /orders
	mux.HandleFunc("GET /orders", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, r, http.StatusOK, `{"status":"success","resource":"orders","action":"list_orders","data":[{"id":5001,"total":99.99}]}`)
	})

	// POST /orders
	mux.HandleFunc("POST /orders", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, r, http.StatusCreated, `{"status":"success","resource":"orders","action":"create_order","message":"Order placed successfully"}`)
	})

	// GET /analytics
	mux.HandleFunc("GET /analytics", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, r, http.StatusOK, `{"status":"success","resource":"analytics","action":"get_metrics","active_users":1024,"requests_per_sec":21500}`)
	})

	// GET /health
	mux.HandleFunc("GET /health", func(w http.ResponseWriter, r *http.Request) {
		jsonResponse(w, r, http.StatusOK, `{"status":"healthy","service":"mock-backend-v1.0"}`)
	})

	log.Println("Mock Backend running on http://localhost:9001")
	if err := http.ListenAndServe(":9001", mux); err != nil {
		log.Fatalf("Mock server failed: %v", err)

	}
}
