package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"golang.org/x/sys/windows/svc"
)

// runAsWindowsService answers the service manager when the process was started
// by it. Stop and Shutdown end the serve context, which cancels a running job
// and returns once the lanes have answered.
func runAsWindowsService(name string, serve func(context.Context) error) (bool, error) {
	isSvc, err := svc.IsWindowsService()
	if err != nil || !isSvc {
		return false, err
	}
	return true, svc.Run(name, handler{serve})
}

type handler struct{ serve func(context.Context) error }

func (h handler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepted = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.serve(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: accepted}
	for {
		select {
		case err := <-done:
			if err != nil {
				// TEMPORARY
				if f, ferr := os.OpenFile(`C:\Windows\Temp\imas-serve-err.txt`, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); ferr == nil {
					fmt.Fprintln(f, time.Now().UTC().Format("15:04:05.000"), err)
					f.Close()
				}
				return false, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				status <- svc.Status{State: svc.StopPending}
				cancel()
				<-done
				return false, 0
			}
		}
	}
}
