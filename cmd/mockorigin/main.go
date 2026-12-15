package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"sync/atomic"
	"syscall"
	"time"
)

func main() {
	defaultAddr := ":9001"
	if v := os.Getenv("ORIGIN_ADDR"); v != "" {
		defaultAddr = v
	}
	defaultDelay := 50 * time.Millisecond
	if v := os.Getenv("ORIGIN_DELAY"); v != "" {
		if parsed, err := time.ParseDuration(v); err == nil {
			defaultDelay = parsed
		}
	}

	addr := flag.String("addr", defaultAddr, "mock origin listen address")
	delay := flag.Duration("delay", defaultDelay, "simulated origin processing latency")
	flag.Parse()

	logger := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	var reqCount atomic.Uint64

	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if *delay > 0 {
			select {
			case <-time.After(*delay):
			case <-r.Context().Done():
				return
			}
		}

		n := reqCount.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "public, max-age=10, stale-while-revalidate=30")
		w.Header().Set("Surrogate-Key", "mock-origin all")

		payload := map[string]any{
			"origin":        "mock-origin",
			"request_count": n,
			"method":        r.Method,
			"path":          r.URL.Path,
			"query":         r.URL.RawQuery,
			"host":          r.Host,
			"forwarded_for": r.Header.Get("X-Forwarded-For"),
			"via":           r.Header.Get("Via"),
			"timestamp":     time.Now().UTC().Format(time.RFC3339Nano),
		}
		_ = json.NewEncoder(w).Encode(payload)
	})

	srv := &http.Server{
		Addr:              *addr,
		Handler:           mux,
		ReadHeaderTimeout: 5 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("mockorigin listening", slog.String("addr", *addr), slog.Duration("delay", *delay))
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("mockorigin failed", slog.String("error", err.Error()))
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
}
