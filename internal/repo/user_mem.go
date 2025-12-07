package repo

import (
	"errors"

	"golang.org/x/crypto/bcrypt"
)

type UserRecord struct {
	ID    int64
	Email string
	Role  string
	Hash  []byte
}

type UserMem struct {
	users map[string]UserRecord
}

func NewUserMem() *UserMem {
	hash := func(s string) []byte {
		h, _ := bcrypt.GenerateFromPassword([]byte(s), bcrypt.DefaultCost)
		return h
	}

	return &UserMem{
		users: map[string]UserRecord{
			"admin@example.com": {
				ID:    1,
				Email: "admin@example.com",
				Role:  "admin",
				Hash:  hash("secret123"),
			},
			"user@example.com": {
				ID:    2,
				Email: "user@example.com",
				Role:  "user",
				Hash:  hash("secret123"),
			},
		},
	}
}

func (r *UserMem) CheckPassword(email, pass string) (struct {
	ID    int64
	Email string
	Role  string
}, error) {
	var result struct {
		ID    int64
		Email string
		Role  string
	}

	user, exists := r.users[email]
	if !exists {
		return result, errors.New("user not found")
	}

	err := bcrypt.CompareHashAndPassword(user.Hash, []byte(pass))
	if err != nil {
		return result, errors.New("invalid password")
	}

	result.ID = user.ID
	result.Email = user.Email
	result.Role = user.Role

	return result, nil
}
