package gateway

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"log"
	"sync"
	"time"
)

type notificationTask struct {
	id, lease, target string
	attempts          int
	event             notificationEvent
}

func (s *Server) claimNotifications(ctx context.Context, limit int) ([]notificationTask, error) {
	now := nowMS()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	var enabled bool
	if err = tx.QueryRowContext(ctx, "select enabled from notification_settings where id=1 for share").Scan(&enabled); err != nil || !enabled {
		return nil, err
	}
	_, err = tx.ExecContext(ctx, `update notification_deliveries set status='failed',updated_at=$1,lease_token=null,lease_until=null,
 error_code=coalesce(error_code,'lease_exhausted') where status='in_flight' and lease_until<=$1 and attempts>=5`, now)
	if err != nil {
		return nil, err
	}
	// An older delivery for the same destination blocks later events even while
	// backing off. Workers may concurrently claim different destinations.
	rows, err := tx.QueryContext(ctx, `with due as (
 select d.id from notification_deliveries d where ((d.status='pending' and d.next_attempt_at<=$1)
 or (d.status='in_flight' and d.lease_until<=$1)) and d.attempts<5 and not exists(
 select from notification_deliveries p where p.target_id=d.target_id and p.status in ('pending','in_flight') and p.queue_order<d.queue_order)
 order by d.queue_order limit $2 for update skip locked
 ) update notification_deliveries d set status='in_flight',attempts=d.attempts+1,lease_token=gen_random_uuid()::text,
 lease_until=$3,next_attempt_at=$3,updated_at=$1 from due,notification_events e where d.id=due.id and e.event_id=d.event_id
 returning d.id,d.lease_token,d.target_id,d.attempts,e.payload`, now, limit, now+30000)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var tasks []notificationTask
	for rows.Next() {
		var task notificationTask
		var data []byte
		if err = rows.Scan(&task.id, &task.lease, &task.target, &task.attempts, &data); err != nil {
			return nil, err
		}
		if err = json.Unmarshal(data, &task.event); err != nil {
			task.event = notificationEvent{}
		}
		tasks = append(tasks, task)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	return tasks, tx.Commit()
}

func (s *Server) deliverNotification(ctx context.Context, task notificationTask) notificationResult {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	t, err := scanNotificationTarget(s.db.QueryRowContext(ctx, notificationTargetQuery+`where t.id=$1 and t.enabled and exists(
 select from notification_deliveries d where d.id=$2 and d.target_id=t.id and d.target_revision=t.revision and d.status='in_flight'
 and d.lease_token=$3 and d.lease_until>$4) and (select enabled from notification_settings where id=1)`, task.target, task.id, task.lease, nowMS()))
	if errors.Is(err, sql.ErrNoRows) {
		return notificationResult{code: "cancelled"}
	}
	if err != nil {
		return notificationResult{code: "credential_read_failed", retry: true}
	}
	credentials, ok := t.reveal(s)
	if !ok {
		return notificationResult{code: "credential_unreadable"}
	}
	req, code := notificationRequest(ctx, t, task.event, credentials)
	if code != "" {
		return notificationResult{code: code}
	}
	return sendNotification(req, t.Type == "feishu")
}

func (s *Server) completeNotification(ctx context.Context, t notificationTask, result notificationResult) error {
	now := nowMS()
	status := "failed"
	next := now
	switch {
	case result.code == "":
		status = "succeeded"
	case result.code == "cancelled":
		status = "cancelled"
	case result.retry && t.attempts < 5:
		status = "pending"
		backoff := [...]int64{5000, 30000, 120000, 600000}
		next += max(backoff[t.attempts-1], result.delay.Milliseconds())
	}
	_, err := s.db.ExecContext(ctx, `update notification_deliveries set status=$3,updated_at=$4,next_attempt_at=$5,last_status_code=$6,
 error_code=$7,lease_token=null,lease_until=null where id=$1 and status='in_flight' and lease_token=$2 and lease_until>$4`,
		t.id, t.lease, status, now, next, logValue(result.status), logValue(result.code))
	return err
}

func (s *Server) runNotificationDeliveries(ctx context.Context) {
	timer := time.NewTicker(time.Second)
	defer timer.Stop()
	var workers sync.WaitGroup
	defer workers.Wait()
	active := make(chan struct{}, 4)
	for ctx.Err() == nil {
		if capacity := cap(active) - len(active); capacity > 0 {
			tasks, err := s.claimNotifications(ctx, capacity)
			if err != nil && ctx.Err() == nil {
				log.Printf("notification claim: %T", err)
			}
			if err == nil {
				for _, task := range tasks {
					active <- struct{}{}
					workers.Go(func() {
						defer func() { <-active }()
						result := s.deliverNotification(ctx, task)
						if err := s.completeNotification(ctx, task, result); err != nil && ctx.Err() == nil {
							log.Printf("notification completion: %T", err)
						}
					})
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}
