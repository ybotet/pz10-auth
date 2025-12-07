package middleware

// ContextKey es un tipo para las claves del contexto
type ContextKey string

// ClaimsKey es la clave para almacenar los claims JWT en el contexto
const ClaimsKey ContextKey = "jwt_claims"
