package core

import (
	"encoding/json"
	"net/http"

	"github.com/golang-jwt/jwt/v5"
	"github.com/ybotet/pz10-auth/internal/http/middleware"
)

// userRepo interface
type userRepo interface {
	CheckPassword(email, pass string) (struct {
		ID    int64
		Email string
		Role  string
	}, error)
}

type jwtSigner interface {
	Sign(userID int64, email, role string) (string, error)
}

type Service struct {
	repo userRepo
	jwt  jwtSigner
}

func NewService(r userRepo, j jwtSigner) *Service {
	return &Service{repo: r, jwt: j}
}

func (s *Service) LoginHandler(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"Email"`
		Password string `json:"Password"`
	}

	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		httpError(w, 400, "Invalid request format")
		return
	}

	if in.Email == "" || in.Password == "" {
		httpError(w, 400, "Email and password are required")
		return
	}

	userInfo, err := s.repo.CheckPassword(in.Email, in.Password)
	if err != nil {
		httpError(w, 401, "Invalid credentials")
		return
	}

	token, err := s.jwt.Sign(userInfo.ID, userInfo.Email, userInfo.Role)
	if err != nil {
		httpError(w, 500, "Failed to generate token")
		return
	}

	jsonResponse(w, map[string]string{
		"token": token,
	})
}

func (s *Service) MeHandler(w http.ResponseWriter, r *http.Request) {
	// Obtener claims del contexto
	claimsValue := r.Context().Value(middleware.ClaimsKey)
	if claimsValue == nil {
		httpError(w, 401, "Not authenticated")
		return
	}

	// Usar jwt.MapClaims en lugar de map[string]interface{}
	claims, ok := claimsValue.(jwt.MapClaims)
	if !ok {
		// También intentar con map[string]interface{} por si acaso
		if mapClaims, ok2 := claimsValue.(map[string]interface{}); ok2 {
			claims = jwt.MapClaims(mapClaims)
		} else {
			httpError(w, 500, "Invalid user data format")
			return
		}
	}

	// Extraer información - manejar tipos correctamente
	userInfo := make(map[string]interface{})

	// sub puede ser float64 (JSON numbers) o int64
	if sub, exists := claims["sub"]; exists {
		userInfo["id"] = sub
	}

	// email y role deben ser strings
	if email, exists := claims["email"]; exists {
		if emailStr, ok := email.(string); ok {
			userInfo["email"] = emailStr
		}
	}

	if role, exists := claims["role"]; exists {
		if roleStr, ok := role.(string); ok {
			userInfo["role"] = roleStr
		}
	}

	// También incluir otros campos si existen
	if iat, exists := claims["iat"]; exists {
		userInfo["issued_at"] = iat
	}

	if exp, exists := claims["exp"]; exists {
		userInfo["expires_at"] = exp
	}

	jsonResponse(w, userInfo)
}

func (s *Service) AdminStats(w http.ResponseWriter, r *http.Request) {
	jsonResponse(w, map[string]interface{}{
		"users":   2,
		"version": "1.0",
		"status":  "ok",
	})
}

func jsonResponse(w http.ResponseWriter, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(data)
}

func httpError(w http.ResponseWriter, code int, message string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(map[string]string{
		"error": message,
	})
}
