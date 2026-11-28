//go:build windows

package service

import (
	"context"
	"io"
	"os"
	"os/signal"
	"path/filepath"

	"golang.org/x/sys/windows/svc"
)

const maxLogBytes = 10 * 1024 * 1024

type handler struct {
	fn  func(ctx context.Context) error
	err error
}

func (h *handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- h.fn(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				h.err = <-done
				return false, 0
			}
		case err := <-done:
			cancel()
			h.err = err
			return false, 0
		}
	}
}

func run(fn func(ctx context.Context) error) error {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
		defer stop()
		return fn(ctx)
	}
	h := &handler{fn: fn}
	if err := svc.Run(Name, h); err != nil {
		return err
	}
	return h.err
}

func logWriter(stderr io.Writer, stateDir string) (io.Writer, func()) {
	if isSvc, err := svc.IsWindowsService(); err != nil || !isSvc {
		return stderr, func() {}
	}
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return stderr, func() {}
	}
	p := filepath.Join(stateDir, "sensor.log")
	if fi, err := os.Stat(p); err == nil && fi.Size() > maxLogBytes {
		_ = os.Rename(p, p+".1")
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return stderr, func() {}
	}
	return f, func() { f.Close() }
}
