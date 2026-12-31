package keypolicy

import (
	"context"

	"github.com/EJCrystal/PrismLLM-Go/internal/routing"
)

// RequestAction resolves an upstream failure before the response is committed.
func (s *Service) RequestAction(ctx context.Context, c routing.Candidate, httpStatus int, upstreamCode, body string) (string, error) {
	policy, err := rulesFor(ctx, s.db, c.Channel)
	if err != nil {
		return "", err
	}
	signal := outcomeSignal{ErrorCode: "upstream_error", HTTPStatus: httpStatus, UpstreamCode: upstreamCode, Body: body}
	if matched := policy.match(signal); matched != nil {
		return matched.RequestAction, nil
	}
	return "", nil
}
