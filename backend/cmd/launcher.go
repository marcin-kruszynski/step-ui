package main

import (
	"context"

	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/term"

	"step-ca-webui/internal/config"
	"step-ca-webui/internal/step"
	"step-ca-webui/internal/uitls"
)

func configuredStepClient(cfg *config.Config) (*step.StepClient, error) {
	if file := os.Getenv("BUNDLED_CA_CONNECTION"); file != "" {
		if err := cfg.LoadBundledCA(file); err != nil {
			return nil, err
		}
	}
	client := step.NewStepClient(cfg.CAURL, cfg.CARootFingerprint, cfg.ProvisionerName, cfg.ProvisionerPassword)
	if cfg.MaxCertDuration != "" {
		maximum, err := time.ParseDuration(cfg.MaxCertDuration)
		if err != nil {
			return nil, fmt.Errorf("invalid CA maximum duration: %w", err)
		}
		client.MaxDuration = maximum
	}
	if publicURL := os.Getenv("CA_PUBLIC_URL"); publicURL != "" {
		client.PublicURL = publicURL
	}
	return client, nil
}

func runCommand(args []string) error {
	switch {
	case len(args) == 1 && args[0] == "tls-id":
		c, err := config.Load()
		if err != nil {
			return err
		}
		if _, err = configuredStepClient(c); err != nil {
			return err
		}
		id, err := uitls.StorageID(os.Getenv("STEP_UI_TLS_DIR"), os.Getenv("STEP_UI_TLS_HOST"), c.CARootFingerprint)
		if err != nil {
			return err
		}
		fmt.Println(id)
		return nil
	case len(args) == 1 && args[0] == "identify":
		return identify()
	case len(args) == 1 && (args[0] == "doctor" || args[0] == "migrate"):
		return doctor(args[0] == "migrate")
	case len(args) == 1 && args[0] == "check-tls":
		_, err := uitls.Supplied()
		if err != nil {
			return fmt.Errorf("invalid TLS certificate or private key")
		}
		return nil
	case args[0] == "admin":
		return runAdminCLI(args[1:])
	case len(args) == 1 && args[0] == "setup":
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		origin, err := cfg.BrowserOrigin()
		if err != nil {
			return err
		}
		if term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd())) {
			if err := runAdminCLI([]string{"create", "--if-missing"}); err != nil {
				return err
			}
		} else {
			fmt.Println("For a first login, run the setup launcher with the same mode flags and the admin action in a terminal.")
		}
		if dir := os.Getenv("STEP_UI_TLS_DIR"); dir != "" {
			managed, err := uitls.IsManaged(dir)
			if err != nil {
				return err
			}
			if managed {
				client, err := configuredStepClient(cfg)
				if err != nil {
					return err
				}
				fmt.Println("To trust the UI on another device, copy the public CA root from the Docker host:")
				fmt.Printf("  docker compose cp step-ui:%s/leaf/root.crt ./step-ui-root.crt\n", dir)
				fmt.Printf("Verify its SHA-256 fingerprint (%s) before importing it into the client's trust store.\n", client.CARootFingerprint)
			}
		}
		fmt.Printf("Open %s and sign in.\n", origin)
		if os.Getenv("BUNDLED_CA_CONNECTION") != "" {
			fmt.Printf("Step CA: %s\n", os.Getenv("CA_PUBLIC_URL"))
		}
		return nil
	case len(args) == 1 && (args[0] == "fingerprint" || args[0] == "test-issuance"):
		cfg, err := config.Load()
		if err != nil {
			return err
		}
		client, err := configuredStepClient(cfg)
		if err != nil {
			return err
		}
		if args[0] == "fingerprint" {
			if client.CARootFingerprint == "" {
				return fmt.Errorf("step-ui has no configured root fingerprint")
			}
			fmt.Printf("CA_ROOT_FINGERPRINT=%s\n", client.CARootFingerprint)
			return nil
		}
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()
		bundle, err := client.IssueCertificate(ctx, "test.example.com", nil, 0, step.DefaultKeyType)
		if err != nil {
			return err
		}
		fmt.Printf("Issued test.example.com with serial %s.\n", bundle.Serial)
		if err := client.RevokeCertificate(ctx, bundle.Serial); err != nil {
			return fmt.Errorf("revoke diagnostic serial %s: %w", bundle.Serial, err)
		}
		fmt.Println("CA confirmed revocation of the diagnostic certificate.")
		return nil
	default:
		return fmt.Errorf("unknown command. Use admin, setup, fingerprint or test-issuance")
	}
}
