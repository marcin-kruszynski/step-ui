package main

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"

	"step-ca-webui/internal/alerts"
	"step-ca-webui/internal/api"
	"step-ca-webui/internal/catrust"
	"step-ca-webui/internal/config"
	"step-ca-webui/internal/db"
	"step-ca-webui/internal/settings"
	"step-ca-webui/internal/step"
)

func main() {
	// Compose supplies variables directly. Native development may run from backend/.
	if err := godotenv.Load(); os.IsNotExist(err) {
		_ = godotenv.Load("../.env")
	}

	// Administrator CLI commands run independently of the HTTP server
	// and do not require a connection to Step CA.
	if len(os.Args) > 1 {
		if os.Args[1] == "healthcheck" {
			client := http.Client{Timeout: 3 * time.Second}
			response, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/health", config.Load().Port))
			if err != nil {
				log.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusOK {
				log.Fatal(response.Status)
			}
			return
		}
		if os.Args[1] != "admin" {
			log.Fatal("Unknown command. Available command: admin")
		}
		if err := runAdminCLI(os.Args[2:]); err != nil {
			log.Fatalf("Administrator command failed: %v", err)
		}
		return
	}

	// Load configuration
	cfg := config.Load()

	// Initialize database
	database, err := db.NewDatabase(cfg.DBPath)
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}

	// Initialize step client
	stepClient := step.NewStepClient(
		cfg.CAURL,
		cfg.CARootFingerprint,
		cfg.ProvisionerName,
		cfg.ProvisionerPassword,
	)

	if err := bootstrapAdmin(database, cfg); err != nil {
		log.Fatalf("Bootstrap local administrator: %v", err)
	}

	// Initialize handlers
	handlers := api.NewHandlers(database, stepClient)

	// Setup Gin router
	r := gin.New()
	r.Use(gin.LoggerWithConfig(gin.LoggerConfig{SkipQueryString: true}), gin.Recovery())

	// Do not trust client-supplied forwarding headers.
	// Proxy trust must be explicitly configured before using
	// forwarded client addresses for security decisions.
	// Proxy headers are untrusted unless a specific proxy IP is configured.
	// The trusted address must identify Caddy's direct TCP connection.
	var trustedProxies []string

	if proxy := os.Getenv("STEP_UI_TRUSTED_PROXY"); proxy != "" {
		ip := net.ParseIP(proxy)
		if ip == nil {
			log.Fatalf("Invalid STEP_UI_TRUSTED_PROXY: expected an IP address")
		}

		trustedProxies = []string{ip.String()}
	}

	if err := r.SetTrustedProxies(trustedProxies); err != nil {
		log.Fatalf("Failed to configure trusted proxies: %v", err)
	}

	// Setup routes
	handlers.SetBearerToken(cfg.APIAuthToken)
	trust := catrust.New(cfg.CAURL, cfg.CARootFingerprint)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var extensions []api.RouteExtension
	store, err := settings.Open(database.DB, cfg.SettingsKeyFile, filepath.Dir(cfg.DBPath))
	if err != nil {
		log.Printf("SSO and alerts unavailable. Check SETTINGS_KEY_FILE or restore the original settings.key: %v", err)
	} else {
		if message := api.ImportSSOFromEnv(store, cfg); message != "" {
			log.Print(message)
		}
		sso := api.NewSSOManager(store, trust, cfg.CORSAllowedOrigin)
		sso.Reload()
		handlers.SetSSO(sso)
		notifications, err := alerts.New(database, store, trust, cfg.CORSAllowedOrigin)
		if err != nil {
			log.Fatalf("Open expiry alerts: %v", err)
		}
		notifications.Start(ctx)
		extensions = append(extensions, notifications.Routes())
	}
	api.SetupRoutes(r, handlers, cfg.CORSAllowedOrigin, extensions...)

	// Start server
	log.Printf("Starting server on port %d", cfg.Port)
	if err := r.Run(fmt.Sprintf(":%d", cfg.Port)); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}
