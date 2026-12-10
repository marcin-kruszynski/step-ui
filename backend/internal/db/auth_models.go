package db

import "time"

type Role string

const (
	RoleAdmin  Role = "admin"
	RoleViewer Role = "viewer"
)

type AuthSource string

const (
	AuthSourceLocal AuthSource = "local"
	AuthSourceOIDC  AuthSource = "oidc"
)

// AdminUser keeps the original upstream table and IDs for existing sessions.
type AdminUser struct {
	ID           uint       `gorm:"primaryKey" json:"id"`
	Username     string     `gorm:"uniqueIndex;not null" json:"username"`
	PasswordHash string     `gorm:"not null" json:"-"`
	Role         Role       `gorm:"not null;default:admin" json:"role"`
	AuthSource   AuthSource `gorm:"not null;default:local" json:"auth_source"`
	OIDCIssuer   string     `gorm:"column:oidc_issuer;uniqueIndex:idx_admin_oidc_identity" json:"-"`
	OIDCSubject  *string    `gorm:"column:oidc_subject;uniqueIndex:idx_admin_oidc_identity" json:"-"`
	CreatedAt    time.Time  `json:"created_at"`
	UpdatedAt    time.Time  `json:"-"`
}

func (u AdminUser) IsLocal() bool { return u.AuthSource == AuthSourceLocal }

// AdminSession stores only the SHA-256 digest of a random browser token.
type AdminSession struct {
	ID        uint      `gorm:"primaryKey"`
	AdminID   uint      `gorm:"index;not null"`
	TokenHash string    `gorm:"uniqueIndex;not null"`
	ExpiresAt time.Time `gorm:"index;not null"`
	CreatedAt time.Time
}
