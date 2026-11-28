//go:build !windows

package service

import (
	"context"
	"io"
	"os"
	"os/signal"
	"syscall"
)

func run(fn func(ctx context.Context) error) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return fn(ctx)
}

func logWriter(stderr io.Writer, _ string) (io.Writer, func()) { return stderr, func() {} }
