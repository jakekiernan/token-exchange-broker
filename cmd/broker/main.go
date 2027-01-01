// Command broker serves the OAuth 2.0 token exchange API.
package main

import (
	"context"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/jakekiernan/token-exchange-broker/internal/broker"
	"github.com/jakekiernan/token-exchange-broker/internal/clock"
	"github.com/jakekiernan/token-exchange-broker/internal/config"
	"github.com/jakekiernan/token-exchange-broker/internal/jwks"
	"github.com/jakekiernan/token-exchange-broker/internal/keys"
	"github.com/jakekiernan/token-exchange-broker/internal/policy"
)

func main() {
	configPath := flag.String("config", "configs/demo.yaml", "path to YAML config")
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Error("config", "err", err)
		os.Exit(1)
	}
	retain := cfg.AccessTokenTTL.Duration() + cfg.ClockSkew.Duration()
	km, err := keys.NewManager(cfg.DataDir+"/keys", cfg.SigningAlg, clock.Real{}, retain)
	if err != nil {
		log.Error("keys", "err", err)
		os.Exit(1)
	}
	engine, err := policy.Load(cfg.PolicyFile)
	if err != nil {
		log.Error("policy", "err", err)
		os.Exit(1)
	}
	srv, err := broker.New(broker.Options{
		Config:     cfg,
		Keys:       km,
		JWKS:       jwks.New(nil),
		Policy:     engine,
		Logger:     log,
		AdminToken: os.Getenv("TOKEN_EXCHANGE_ADMIN_TOKEN"),
	})
	if err != nil {
		log.Error("broker", "err", err)
		os.Exit(1)
	}

	public := &http.Server{
		Addr:              cfg.Listen,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       15 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	errCh := make(chan error, 2)
	go func() {
		log.Info("listening", "addr", cfg.Listen)
		errCh <- public.ListenAndServe()
	}()

	var admin *http.Server
	if tok := os.Getenv("TOKEN_EXCHANGE_ADMIN_TOKEN"); tok != "" {
		admin = &http.Server{
			Addr:              cfg.AdminListen,
			Handler:           srv.AdminHandler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       15 * time.Second,
			WriteTimeout:      15 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		go func() {
			log.Info("admin listening", "addr", cfg.AdminListen)
			errCh <- admin.ListenAndServe()
		}()
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	select {
	case err := <-errCh:
		if err != nil && err != http.ErrServerClosed {
			log.Error("serve", "err", err)
			os.Exit(1)
		}
	case <-sig:
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = public.Shutdown(ctx)
	if admin != nil {
		_ = admin.Shutdown(ctx)
	}
}
