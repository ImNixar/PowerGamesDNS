package main

import (
	"context"
	"time"

	"github.com/ImNixar/PowerGamesDNS/internal/database"
	"github.com/ImNixar/PowerGamesDNS/internal/service/acme"
	internalWeb "github.com/ImNixar/PowerGamesDNS/internal/web"
)

func startACMERenewalLoop(db *database.DB, acmeMgr *acme.Manager, ws *internalWeb.WebServer) func() {
	if acmeMgr == nil || ws == nil {
		return func() {}
	}
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(24 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-t.C:
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
				ws.RenewIfDue(ctx)
				ws.RenewSubscriptionIfDue(ctx)
				ws.RenewDOTIfDue(ctx)
				if pemKey, err := acmeMgr.ExportAccountKeyPEM(); err == nil && pemKey != "" {
					_ = db.SetSetting("acme", map[string]string{"account_key": pemKey})
				}
				cancel()
			}
		}
	}()
	return func() {
		close(stop)
		<-done
	}
}
