package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"gorm.io/gorm"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/uitls"
)

// Only the container's service user may connect. This listener never shares
// routes with the public HTTP server. Password entry and hashing stay in CLI.
const adminSocket = "/tmp/step-ui-admin.sock"

type adminRequest struct {
	Action, Username, Hash string
	ID                     uint
}
type adminResult struct {
	Leaf, Anchor []byte
	Exists       bool
	ID           uint
	Username     string
	Error        string
}
type adminCall func(adminRequest) (adminResult, error)

func localAdmin(database *gorm.DB) adminCall {
	return func(q adminRequest) (adminResult, error) {
		var r adminResult
		switch q.Action {
		case "exists":
			var n int64
			err := database.Model(&db.AdminUser{}).Count(&n).Error
			r.Exists = n > 0
			return r, err
		case "find":
			var admins []db.AdminUser
			query := database.Where("role = ? AND auth_source = ?", db.RoleAdmin, db.AuthSourceLocal)
			if q.Username != "" {
				query = query.Where("username = ?", q.Username)
			}
			if err := query.Limit(2).Find(&admins).Error; err != nil {
				return r, err
			}
			if len(admins) != 1 {
				return r, errors.New("password recovery requires exactly one administrator; specify a local administrator username")
			}
			r.ID, r.Username = admins[0].ID, admins[0].Username
			return r, nil
		case "create":
			if q.Username != "" && len(q.Username) <= 64 && q.Hash != "" {
				return r, insertAdmin(database, q.Username, q.Hash)
			}
		case "reset":
			if q.ID != 0 && q.Hash != "" {
				return r, updateAdminPassword(database, q.ID, q.Hash)
			}
		}
		return r, errors.New("invalid administrator operation")
	}
}

func startAdmin(database *gorm.DB, gate *admission, socketPath string, active ...*uitls.Manager) (func(), error) {
	if err := os.Remove(socketPath); err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	l, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err = os.Chmod(socketPath, 0600); err != nil {
		l.Close()
		return nil, err
	}
	call := localAdmin(database)
	server := &http.Server{ReadTimeout: 5 * time.Second, WriteTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var q adminRequest
		if r.Method != "POST" || json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&q) != nil {
			w.WriteHeader(400)
			return
		}
		// Admission belongs to the decoded operation, not the connection.
		if !gate.enter() {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		defer gate.active.Done()
		var result adminResult
		var err error
		if q.Action == "active-tls" && len(active) == 1 && active[0] != nil {
			result.Leaf, result.Anchor, err = active[0].Public()
		} else {
			result, err = call(q)
		}
		if err != nil {
			result.Error = err.Error()
		}
		json.NewEncoder(w).Encode(result)
	})}
	go server.Serve(l)
	return func() { server.Shutdown(context.Background()) }, nil
}

func remoteAdmin(q adminRequest) (adminResult, error) {
	var result adminResult
	client := http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{DisableKeepAlives: true, DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "unix", adminSocket)
	}}}
	body, err := json.Marshal(q)
	if err != nil {
		return result, err
	}
	response, err := client.Post("http://localhost/", "application/json", bytes.NewReader(body))
	if err != nil {
		return result, errors.New("administrator service unavailable; check step-ui readiness")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return result, errors.New("administrator service unavailable; check step-ui readiness")
	}
	err = json.NewDecoder(response.Body).Decode(&result)
	if result.Error != "" {
		return result, errors.New(result.Error)
	}
	return result, err
}
