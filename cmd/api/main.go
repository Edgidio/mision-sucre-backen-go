package main

import (
	"context"
	"errors"
	"log/slog"
	"os"
	"os/signal"
	"syscall"

	"mision-sucre/server/internal/config"
	"mision-sucre/server/internal/database"
	"mision-sucre/server/internal/httpapi"
)

func run(log *slog.Logger) error {
	cfg, err := config.Load()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	db, err := database.Open(ctx, cfg)
	if err != nil {
		return err
	}
	defer db.Close()
	seeded, err := database.Initialize(ctx, db, cfg)
	if err != nil {
		return err
	}
	if err := cfg.ConsumeBootstrap(); err != nil {
		return errors.New("la base ya guardó el estado inicial, pero no se pudieron retirar las credenciales de seed")
	}
	if seeded {
		log.Info("super_admin_created_by_one_time_seed")
	} else {
		log.Info("super_admin_seed_already_consumed")
	}
	app, err := httpapi.New(cfg, db, log)
	if err != nil {
		return err
	}
	listening := make(chan error, 1)
	go func() { listening <- app.Listen(cfg.Address()) }()
	select {
	case err := <-listening:
		return err
	case <-ctx.Done():
		shutdown, cancel := context.WithTimeout(context.Background(), cfg.ShutdownTimeout)
		defer cancel()
		return app.ShutdownWithContext(shutdown)
	}
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	if err := run(log); err != nil {
		log.Error("server_stopped", "error", err.Error())
		os.Exit(1)
	}
}
