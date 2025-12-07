package middleware

import (
	"fmt"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
)

func AuthZRoles(allowedRoles ...string) func(http.Handler) http.Handler {
	allowedSet := make(map[string]bool)
	for _, role := range allowedRoles {
		allowedSet[role] = true
	}

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Obtener claims del contexto
			claimsValue := r.Context().Value(ClaimsKey)
			if claimsValue == nil {
				http.Error(w, "Unauthorized - No token", http.StatusUnauthorized)
				return
			}

			// Debug: mostrar tipo
			fmt.Printf("AuthZ: Tipo recibido: %T\n", claimsValue)

			// Extraer claims de manera flexible
			var claims map[string]interface{}

			switch v := claimsValue.(type) {
			case jwt.MapClaims:
				claims = map[string]interface{}(v)
				fmt.Println("AuthZ: Caso jwt.MapClaims")
			case map[string]interface{}:
				claims = v
				fmt.Println("AuthZ: Caso map[string]interface{}")
			default:
				fmt.Printf("AuthZ: Tipo desconocido: %T\n", v)
				http.Error(w, "Invalid token data", http.StatusUnauthorized)
				return
			}

			// Extraer rol
			roleVal, exists := claims["role"]
			if !exists {
				http.Error(w, "No role in token", http.StatusForbidden)
				return
			}

			fmt.Printf("AuthZ: Role value: %v (type: %T)\n", roleVal, roleVal)

			role := fmt.Sprintf("%v", roleVal)

			// Verificar permiso
			if !allowedSet[role] {
				http.Error(w, fmt.Sprintf("Forbidden - Role '%s' not allowed", role), http.StatusForbidden)
				return
			}

			fmt.Printf("AuthZ: Access granted for role: %s\n", role)
			next.ServeHTTP(w, r)
		})
	}
}
