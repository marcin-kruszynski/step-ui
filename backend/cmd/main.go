package main

import (
	"context"
	"encoding/pem"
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
	"step-ca-webui/internal/uitls"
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
			response, err := client.Get(fmt.Sprintf("http://127.0.0.1:%d/health", config.Port()))
			if err != nil {
				log.Fatal(err)
			}
			response.Body.Close()
			if response.StatusCode != http.StatusOK {
				log.Fatal(response.Status)
			}
			return
		}
		if err := runCommand(os.Args[1:]); err != nil {
			log.Fatal(err)
		}
		return
	}

	// Load configuration
	cfg, err := config.Load()
	if err != nil {
		log.Fatal(err)
	}
	stepClient, err := configuredStepClient(cfg)
	if err != nil {
		log.Fatal(err)
	}
	trustedOrigin, err := cfg.BrowserOrigin()
	if err != nil {
		log.Fatal(err)
	}

	var database *db.Database
	if os.Getenv("BUNDLED_CA_CONNECTION") != "" {
		database, err = db.NewBundledDatabase(cfg.DBPath, cfg.CARootFingerprint)
	} else {
		database, err = db.NewDatabase(cfg.DBPath)
	}
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}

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
	var caddyIP net.IP

	if proxy := os.Getenv("STEP_UI_TRUSTED_PROXY"); proxy != "" {
		caddyIP = net.ParseIP(proxy)
		if caddyIP == nil {
			log.Fatalf("Invalid STEP_UI_TRUSTED_PROXY: expected an IP address")
		}

		trustedProxies = []string{caddyIP.String()}
	}

	if err := r.SetTrustedProxies(trustedProxies); err != nil {
		log.Fatalf("Failed to configure trusted proxies: %v", err)
	}

	// Setup routes
	trust := catrust.New(cfg.CAURL, cfg.CARootFingerprint)
	serveRoots := func(c *gin.Context) {
		roots, err := trust.RootsPEM(c.Request.Context())
		if err != nil {
			log.Printf("Fetch public CA roots: %v", err)
			c.String(http.StatusBadGateway, "Could not retrieve verified roots from the configured Step CA.")
			return
		}
		c.Header("Cache-Control", "no-store")
		if c.FullPath() == "/root.cer" {
			// RootsPEM validates the bundle and puts the fingerprint-pinned root first.
			root, _ := pem.Decode(roots)
			c.Header("Content-Disposition", `attachment; filename="root.cer"`)
			c.Data(http.StatusOK, "application/x-x509-ca-cert", root.Bytes)
			return
		}
		c.Header("Content-Disposition", `attachment; filename="roots.pem"`)
		c.Data(http.StatusOK, "application/x-pem-file", roots)
	}
	r.GET("/roots.pem", serveRoots)
	r.GET("/root.cer", serveRoots)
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
		sso := api.NewSSOManager(store, trust, trustedOrigin)
		sso.Reload()
		handlers.SetSSO(sso)
		notifications, err := alerts.New(database, store, trust, trustedOrigin)
		if err != nil {
			log.Fatalf("Open certificate alerts: %v", err)
		}
		notifications.Start(ctx)
		database.OnCertificate = notifications.Notify
		database.OnSSOAvailability = notifications.NotifySSO
		extensions = append(extensions, notifications.Routes())
	}
	if dir := os.Getenv("STEP_UI_TLS_DIR"); dir != "" {
		manager, err := uitls.Start(ctx, dir, os.Getenv("STEP_UI_TLS_HOST"), stepClient, trust, store)
		if err != nil {
			log.Fatalf("Prepare UI HTTPS: %v", err)
		}
		handlers.SetUITLS(manager, caddyIP)
	}
	api.SetupRoutes(r, handlers, trustedOrigin, extensions...)

	// Start server
	log.Printf("Starting server on port %d", cfg.Port)
	if err := newServer(fmt.Sprintf(":%d", cfg.Port), r).ListenAndServe(); err != nil {
		log.Fatalf("Failed to start server: %v", err)
	}
}
