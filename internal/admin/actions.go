package admin

import "path"

// Audit actions use the mux's registered patterns so failed authentication and
// validation get the same action as successful writes, without parsing IDs.
var auditActions = map[string]string{
	"POST /admin/api/login":                                                       "admin.login",
	"POST /admin/api/logout":                                                      "admin.logout",
	"PUT /admin/api/account/avatar":                                               "account.avatar.update",
	"PUT /admin/api/account/password":                                             "account.password.update",
	"DELETE /admin/api/responses-connections/{id}":                                "websocket.disconnect",
	"POST /admin/api/model-suggestions":                                           "admin.model_suggestions",
	"PUT /admin/api/model-routes":                                                 "model_route.pin.update",
	"PUT /admin/api/model-routes/credential-policy":                               "model_route.credential_policy.update",
	"POST /admin/api/channels/model-discovery":                                    "channel.discover_models",
	"POST /admin/api/channels/{id}/probe-protocols":                               "channel.probe_protocols",
	"POST /admin/api/channels/{id}/model-test":                                    "channel.model_test",
	"POST /admin/api/iq-tests/questions":                                          "iq_question.create",
	"PUT /admin/api/iq-tests/questions/{id}":                                      "iq_question.update",
	"DELETE /admin/api/iq-tests/questions/{id}":                                   "iq_question.delete",
	"POST /admin/api/iq-tests":                                                    "iq_test.run",
	"POST /admin/api/model-tests/fingerprint":                                     "model_test.fingerprint_run",
	"POST /admin/api/channels/{id}/cooldown/clear":                                "channel.cooldown.clear",
	"POST /admin/api/channels/{id}/keys/{keyId}/models/refresh":                   "channel_key.models.refresh",
	"POST /admin/api/channels":                                                    "channel.create",
	"PUT /admin/api/channels/{id}":                                                "channel.update",
	"PUT /admin/api/channels/{id}/enabled":                                        "channel.update",
	"DELETE /admin/api/channels/{id}":                                             "channel.delete",
	"PUT /admin/api/channels/{id}/key-disable-policy":                             "channel.key_disable_policy.update",
	"PUT /admin/api/channels/{id}/quota-settings":                                 "channel.quota.update",
	"PUT /admin/api/channels/{id}/keys/{keyId}/quota-settings":                    "channel.quota.update",
	"POST /admin/api/client-keys":                                                 "client_key.create",
	"PUT /admin/api/client-keys/{id}":                                             "client_key.update",
	"DELETE /admin/api/client-keys/{id}":                                          "client_key.delete",
	"POST /admin/api/client-keys/{id}/rotate":                                     "client_key.rotate",
	"POST /admin/api/client-keys/{id}/revoke":                                     "client_key.revoke",
	"POST /admin/api/model-prices":                                                "model_price.create",
	"POST /admin/api/model-prices/batch":                                          "model_price.batch",
	"PUT /admin/api/model-prices/{id}":                                            "model_price.update",
	"DELETE /admin/api/model-prices/{id}":                                         "model_price.delete",
	"POST /admin/api/model-default-prices":                                        "model_default_price.create",
	"PUT /admin/api/model-default-prices/{id}":                                    "model_default_price.update",
	"DELETE /admin/api/model-default-prices/{id}":                                 "model_default_price.delete",
	"PUT /admin/api/request-log-retention":                                        "request_log.retention.update",
	"POST /admin/api/request-log-retention/cleanup":                               "request_log.cleanup",
	"PUT /admin/api/model-test-settings":                                          "model_test_settings.update",
	"PUT /admin/api/upstream-request-settings":                                    "upstream_request_settings.update",
	"POST /admin/api/upstream-request-settings/header-catalog/refresh":            "upstream_header_catalog.refresh",
	"PUT /admin/api/upstream-request-settings/header-profiles/{profileId}/pin":    "upstream_header_profile.pin",
	"DELETE /admin/api/upstream-request-settings/header-profiles/{profileId}/pin": "upstream_header_profile.pin",
	"PUT /admin/api/upstream-model-sync-settings":                                 "upstream_model_sync_settings.update",
	"PUT /admin/api/system-prompt-settings":                                       "system_prompt_settings.update",
	"POST /admin/api/egress-proxies":                                              "egress_proxy.create",
	"PUT /admin/api/egress-proxies/{id}":                                          "egress_proxy.update",
	"DELETE /admin/api/egress-proxies/{id}":                                       "egress_proxy.delete",
	"POST /admin/api/egress-proxies/{id}/test":                                    "egress_proxy.test",
	"PUT /admin/api/key-auto-disable-settings":                                    "key_auto_disable_settings.update",
	"PUT /admin/api/notification-settings":                                        "notification.settings.update",
	"POST /admin/api/notification-targets":                                        "notification.target.create",
	"PUT /admin/api/notification-targets/{id}":                                    "notification.target.update",
	"DELETE /admin/api/notification-targets/{id}":                                 "notification.target.delete",
	"POST /admin/api/notification-targets/{id}/test":                              "notification.test",
}

func auditAction(pattern, requestPath string) string {
	switch pattern {
	case "POST /admin/api/request-log-bodies/compression/{action}":
		switch action := path.Base(requestPath); action {
		case "verify", "start", "stop", "resume":
			return "request_body_compression." + action
		}
	case "PUT /admin/api/iq-tests/{id}/{action}":
		if path.Base(requestPath) == "manual-verdict" {
			return "iq_test.manual_verdict"
		}
	}
	if action := auditActions[pattern]; action != "" {
		return action
	}
	return "admin.write"
}
