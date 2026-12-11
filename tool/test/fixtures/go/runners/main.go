package main

import (
	"net/http"

	"github.com/gorilla/mux"
)

func main() {
	r := mux.NewRouter()
	api := r.PathPrefix("/api").Subrouter()
	api.HandleFunc("/internal/runners", RegisterRunner).Methods("POST")
	api.HandleFunc("/internal/reset", ResetAll).Methods("POST")
	api.HandleFunc("/auth/oidc/{provider}/login", OidcLogin).Methods("POST")
	http.ListenAndServe(":8080", r)
}

// a runner registers with the token it was issued
func RegisterRunner(w http.ResponseWriter, r *http.Request) {
	var register RunnerRegistration
	if register.RegistrationToken == "" {
		return
	}
}

func ResetAll(w http.ResponseWriter, r *http.Request) {}

func OidcLogin(w http.ResponseWriter, r *http.Request) {}
