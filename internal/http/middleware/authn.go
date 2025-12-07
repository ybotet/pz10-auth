package middleware

import (
	"context"
	"fmt"
	"net/http"
	"strings"

	"github.com/ybotet/pz10-auth/internal/platform/jwt"
)

func AuthN(v jwt.Validator) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// 1. Extraer el token del header
			authHeader := r.Header.Get("Authorization")
			if authHeader == "" {
				http.Error(w, "Authorization header required", http.StatusUnauthorized)
				return
			}

			// 2. Verificar formato "Bearer <token>"
			parts := strings.Split(authHeader, " ")
			if len(parts) != 2 || strings.ToLower(parts[0]) != "bearer" {
				http.Error(w, "Authorization header format must be: Bearer <token>", http.StatusUnauthorized)
				return
			}

			tokenStr := parts[1]

			// 3. Parsear y validar el token
			claims, err := v.Parse(tokenStr)
			if err != nil {
				http.Error(w, fmt.Sprintf("Invalid token: %v", err), http.StatusUnauthorized)
				return
			}

			// 4. Verificar que el token tenga los campos requeridos
			if _, ok := claims["sub"]; !ok {
				http.Error(w, "Token missing subject", http.StatusUnauthorized)
				return
			}

			if _, ok := claims["role"]; !ok {
				http.Error(w, "Token missing role", http.StatusUnauthorized)
				return
			}

			// 5. Agregar claims al contexto
			ctx := context.WithValue(r.Context(), ClaimsKey, claims)

			// 6. Pasar al siguiente handler
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
