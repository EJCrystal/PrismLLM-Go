package gateway

import (
	"context"
	"log"
	"time"
)

// runKeyRecovery also restores idle keys that receive no recovery probes.
func (s *Server) runKeyRecovery(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			recovered, err := s.keyPolicy.RecoverExpired(ctx, time.Now())
			if err != nil && ctx.Err() == nil {
				log.Printf("key recovery: %v", err)
			}
			for _, key := range recovered {
				if err := s.routing.ClearCooldown(ctx, key.ChannelID, key.KeyID, ""); err != nil {
					log.Printf("clear recovered key cooldown: %v", err)
				}
			}
			if len(recovered) != 0 {
				s.admin.ProvidersChanged()
			}
		}
	}
}
