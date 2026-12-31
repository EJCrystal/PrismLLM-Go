package channel

import (
	"errors"
	"net/http"

	"github.com/EJCrystal/PrismLLM-Go/internal/httpapi"
	"github.com/EJCrystal/PrismLLM-Go/internal/store"
)

type Issue struct {
	Status        int
	Code, Message string
}

func (e Issue) Error() string      { return e.Message }
func Invalid(message string) error { return Issue{400, "invalid_channel", message} }

func WriteError(w http.ResponseWriter, err error) bool {
	if err == nil {
		return false
	}
	var issue Issue
	switch {
	case errors.As(err, &issue):
		httpapi.Fail(w, issue.Status, issue.Code, issue.Message)
	case store.SQLStateIs(err, "23505"):
		httpapi.Fail(w, 409, "channel_name_exists", "渠道或密钥名称已存在")
	case store.SQLStateIs(err, "23503"):
		httpapi.Fail(w, 400, "invalid_channel_proxy", "密钥绑定的代理不存在或仍被使用")
	default:
		httpapi.ChannelReadError(w, err)
	}
	return true
}
