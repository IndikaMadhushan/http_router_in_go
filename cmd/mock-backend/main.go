package main

import (
	"fmt"
	"log"
	"net/http"
)

func main() {
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		fmt.Fprintln(w, `{"status":"success","message":"Hello from Mock Backend"}`)
	})

	log.Println("Mock Backend running on http://localhost:9001")
	if err := http.ListenAndServe(":9001", nil); err != nil {
		log.Fatalf("Mock server failed: %v", err)
	}
}
