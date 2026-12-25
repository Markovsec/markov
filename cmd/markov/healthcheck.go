package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// runHealthcheck probes the local /healthz endpoint for distroless container healthchecks.
// Invoke via: markov healthcheck [-url http://127.0.0.1:8080/healthz] [-timeout 2s]
func runHealthcheck(ctx context.Context, args []string, out io.Writer) error {
	if ctx == nil {
		ctx = context.Background()
	}
	if out == nil {
		out = io.Discard
	}

	fs := flag.NewFlagSet("healthcheck", flag.ContinueOnError)
	fs.SetOutput(out)

	targetURL := fs.String("url", "http://127.0.0.1:8080/healthz", "Healthcheck endpoint URL")
	timeout := fs.Duration("timeout", 2*time.Second, "HTTP probe timeout")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("healthcheck: unexpected positional arguments: %v", fs.Args())
	}

	u := strings.TrimSpace(*targetURL)
	if u == "" {
		return fmt.Errorf("healthcheck: -url cannot be empty")
	}

	reqCtx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u, nil)
	if err != nil {
		return fmt.Errorf("healthcheck: build request: %w", err)
	}

	client := &http.Client{Timeout: *timeout}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck: probe %s failed: %w", u, err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck: %s returned HTTP %d", u, resp.StatusCode)
	}
	return nil
}
