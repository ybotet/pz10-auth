package router

import (
	"net/http"

	"github.com/go-chi/chi/v5"

	"github.com/ybotet/pz10-auth/internal/core"
	"github.com/ybotet/pz10-auth/internal/http/middleware"
	"github.com/ybotet/pz10-auth/internal/platform/config"
	"github.com/ybotet/pz10-auth/internal/platform/jwt"
	"github.com/ybotet/pz10-auth/internal/repo"
)

func Build(cfg config.Config) http.Handler {
	r := chi.NewRouter()

	// Crear dependencias
	userRepo := repo.NewUserMem()
	jwtValidator := jwt.NewHS256(cfg.JWTSecret, cfg.JWTTTL)
	service := core.NewService(userRepo, jwtValidator)

	// Rutas públicas
	r.Post("/api/v1/login", service.LoginHandler)

	// Grupo de rutas protegidas (requieren autenticación)
	r.Group(func(protected chi.Router) {
		// Aplicar middleware de autenticación
		protected.Use(middleware.AuthN(jwtValidator))

		// Rutas accesibles por usuarios autenticados
		protected.Get("/api/v1/me", service.MeHandler)

		// Subgrupo para administradores
		protected.Group(func(admin chi.Router) {
			// Aplicar middleware de autorización para admin
			admin.Use(middleware.AuthZRoles("admin"))
			admin.Get("/api/v1/admin/stats", service.AdminStats)
		})
	})

	return r
}
