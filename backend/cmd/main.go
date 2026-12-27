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
	"step-ca-webui/internal/web"
)

func main() {
	// Compose supplies variables directly. Native development may run from backend/.
	if err := godotenv.Load(); os.IsNotExist(err) {
		_ = godotenv.Load("../.env")
	}

	if len(os.Args) == 1 || len(os.Args) == 2 && os.Args[1] == "healthcheck" {
		dir, mode := os.Getenv("STEP_UI_TLS_DIR"), os.Getenv("STEP_UI_TLS_MODE")
		if dir != "" || config.Port() == 8443 || mode == "files" || mode == "step-ca" || autoMode() && mode == "auto" || os.Getenv("STEP_UI_PUBLISHED_HTTPS") != "" {
			if dir != "/managed" || config.Port() != 8443 || mode == "off" || os.Getenv("STEP_UI_TLS_HOST") == "" {
				log.Fatal("Inconsistent HTTPS listener configuration")
			}
		}
	}

	// Installation admin commands use the running server over a private socket.
	initialize := len(os.Args) == 2 && os.Args[1] == "initialize" && os.Getenv("STEP_UI_WEB") == "1"
	if len(os.Args) > 1 && !initialize {
		if os.Args[1] == "healthcheck" {
			client := http.Client{Timeout: 3 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
			scheme := "http"
			if dir := os.Getenv("STEP_UI_TLS_DIR"); dir != "" {
				identity, err := remoteAdmin(adminRequest{Action: "active-tls"})
				if err != nil {
					log.Fatal(err)
				}
				tr, err := uitls.HealthTransport(identity.Leaf, identity.Anchor)
				if err != nil {
					log.Fatal(err)
				}
				client.Transport = tr
				scheme = "https"
			}
			response, err := client.Get(fmt.Sprintf("%s://127.0.0.1:%d/readyz", scheme, config.Port()))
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

	installed := os.Getenv("STEP_UI_WEB") == "1"
	if _, e := os.Stat("/app/web.sha256"); e == nil && !installed {
		log.Fatal("Keep STEP_UI_WEB enabled in the installation image")
	}
	if installed && os.Getenv("STEP_UI_SOURCE") != "" {
		log.Fatal("Use doctor and migrate on a copy before regular startup")
	}
	fresh := false
	var verified os.FileInfo
	var export web.Export
	if installed {
		if !autoMode() {
			if err = verifyConfig(cfg); err != nil {
				log.Fatal(err)
			}
		}
		export, err = web.Load("/app/web", "/app/web.sha256", "/app/web.required")
		if err != nil {
			log.Fatalf("Invalid web export: %v", err)
		}
		if autoMode() {
			if initialize {
				log.Fatal("Use the normal Compose command")
			}
			if err = preflight(cfg); err != nil {
				log.Fatal(err)
			}
			release, e := startStore(cfg, "/app/state", os.Getenv("STEP_UI_INSTALL") == "existing", verifyStart)
			if e != nil {
				log.Fatal(e)
			}
			defer release()
		}
		if initialize {
			if err = checkFresh(cfg); err != nil {
				log.Fatal(err)
			}
			fresh = true
		} else {
			verified, err = os.Lstat(cfg.DBPath)
			if err != nil {
				log.Fatal("Restore the stopped inventory")
			}
			release, e := lockExisting(cfg.DBPath)
			if e != nil {
				log.Fatal(e)
			}
			defer release()
			if e = inventoryAccess(cfg.DBPath); e != nil {
				log.Fatal(e)
			}
			if e = validate(cfg, ""); e != nil {
				log.Fatal(e)
			}
		}
		if err = preflight(cfg); err != nil {
			log.Fatal(err)
		}
	}

	unlock, err := lockInventory(cfg.DBPath)
	if err != nil {
		log.Fatal(err)
	}
	defer unlock()
	// A previous successful open is durable even if Compose never finished
	// waiting for an optional service. Do not silently recreate a lost DB.
	opened := filepath.Join(filepath.Dir(cfg.DBPath), ".step-ui-owner", "opened")

	if installed {
		if _, err := os.Stat(opened); err == nil {
			if info, err := os.Stat(cfg.DBPath); err != nil || info.Size() == 0 {
				log.Fatal("Inventory is missing. Restore the matching database.")
			}
		} else if !os.IsNotExist(err) {
			log.Fatal(err)
		}
	}
	var database *db.Database
	if fresh {
		if _, e := os.Lstat(cfg.DBPath); !os.IsNotExist(e) {
			log.Fatal("Inventory appeared during initialization")
		}
		var pin *string
		if os.Getenv("BUNDLED_CA_CONNECTION") != "" {
			pin = &cfg.CARootFingerprint
		}
		database, err = db.Install(cfg.DBPath, pin, stamp(cfg))
	} else if installed {
		if !sameInventory(cfg.DBPath, verified) {
			log.Fatal("Inventory replaced during startup")
		}
		cfg.SettingsKeyFile = keyPath(cfg)
		database, err = db.Restart(cfg.DBPath)
	} else if os.Getenv("BUNDLED_CA_CONNECTION") != "" {
		database, err = db.NewBundledDatabase(cfg.DBPath, cfg.CARootFingerprint)
	} else {
		database, err = db.NewDatabase(cfg.DBPath)
	}
	if err != nil {
		log.Fatalf("Failed to initialize database: %v", err)
	}

	if installed {
		if fresh {
			release, e := lockExisting(cfg.DBPath)
			if e != nil {
				log.Fatal(e)
			}
			defer release()
		}
		if err := os.Mkdir(opened, 0700); err != nil && !os.IsExist(err) {
			log.Fatal(err)
		}
	}

	if fresh {
		pool, e := database.DB.DB()
		if e != nil || pool.Close() != nil {
			log.Fatal("Cannot close initialized database")
		}
		fmt.Println("Initialized schema 400. Start the server in restart mode.")
		return
	}
	if err := bootstrapAdmin(database, cfg); err != nil {
		log.Fatalf("Bootstrap local administrator: %v", err)
	}

	// Initialize handlers
	handlers := api.NewHandlers(database, stepClient)

	// Setup Gin router
	r := gin.New()
	r.Use(func(c *gin.Context) { c.Header("Cache-Control", "no-store"); c.Next() })
	r.Use(gin.LoggerWithConfig(gin.LoggerConfig{SkipQueryString: true}), gin.Recovery())

	// Do not trust client-supplied forwarding headers.
	// Proxy trust must be explicitly configured before using
	// forwarded client addresses for security decisions.
	// Proxy headers are untrusted unless a specific proxy IP is configured.
	// The trusted address must identify the proxy's direct TCP connection.
	var trustedProxies []string
	var proxyIP net.IP

	if proxy := os.Getenv("STEP_UI_TRUSTED_PROXY"); proxy != "" {
		proxyIP = net.ParseIP(proxy)
		if proxyIP == nil {
			log.Fatalf("Invalid STEP_UI_TRUSTED_PROXY: expected an IP address")
		}

		trustedProxies = []string{proxyIP.String()}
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
	var workers []func()
	handlers.MonitorIssuer(ctx, trust)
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
		workers = append(workers, sso.Stop)
		handlers.SetSSO(sso)
		notifications, err := alerts.New(database, store, trust, trustedOrigin)
		if err != nil {
			log.Fatalf("Open certificate alerts: %v", err)
		}
		notifications.Start(ctx)
		workers = append(workers, notifications.Wait)
		database.OnCertificate = notifications.Notify
		database.OnSSOAvailability = notifications.NotifySSO
		extensions = append(extensions, notifications.Routes())
	}
	var https *uitls.Manager
	if dir := os.Getenv("STEP_UI_TLS_DIR"); dir != "" {
		manager, err := uitls.Start(ctx, dir, os.Getenv("STEP_UI_TLS_HOST"), stepClient, trust, store)
		if err != nil {
			log.Fatalf("Prepare UI HTTPS: %v", err)
		}
		if manager != nil {
			handlers.SetUITLS(manager)
		}
		https = manager
		if https == nil {
			https, err = uitls.Files(ctx)
			if err != nil {
				log.Fatal(err)
			}
		}
		handlers.SetUITLS(https)
		workers = append(workers, https.Wait)
	}
	api.SetupRoutes(r, handlers, trustedOrigin, extensions...)
	pool, err := database.DB.DB()
	if err != nil {
		log.Fatal(err)
	}
	web.Register(r, export, pool.Ping)

	var gate admission
	stopAdmin := func() {}
	if os.Getenv("STEP_UI_WEB") == "1" {
		stopAdmin, err = startAdmin(database.DB, &gate, adminSocket, https)
		if err != nil {
			log.Fatal(err)
		}
	}
	// Start server
	log.Printf("Starting server on port %d", cfg.Port)
	server := newServer(fmt.Sprintf(":%d", cfg.Port), r)
	if https != nil {
		server.TLSConfig = https.Config()
	}
	err = serve(server, 70*time.Second, &gate)
	cancel()
	stopAdmin()
	for _, wait := range workers {
		wait()
	}
	if closeErr := pool.Close(); closeErr != nil {
		log.Print(closeErr)
	}
	if err != nil {
		log.Fatal(err)
	}
	log.Print("HTTP stopped, workers stopped and database closed")
}
