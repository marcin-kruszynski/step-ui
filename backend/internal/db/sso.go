package db

import "time"

// One active provider per installation. Store only its policy fingerprint
// and observation times, never a provider response or an account identifier.
type SSOHealth struct {
	ID              uint `gorm:"primaryKey"`
	Policy          string
	FirstFailure    time.Time
	LastObservation time.Time
	Unavailable     bool
}

// SSOAvailability is the complete set of data shared with alert destinations.
type SSOAvailability struct {
	Available bool      `json:"available"`
	Timestamp time.Time `json:"timestamp"`
}

func (s SSOAvailability) Event() string {
	if s.Available {
		return "sso_recovered"
	}
	return "sso_unavailable"
}
