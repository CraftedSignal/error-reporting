package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/api/idtoken"

	"github.com/craftedsignal/error-reporting/internal"
)

func testBudgetConfig() budgetConfig {
	return budgetConfig{Audience: "https://ingestor.example.run.app", ServiceAccount: "budget-push@project.iam.gserviceaccount.com", Subscription: "projects/project/subscriptions/budget-alerts", BillingAccountID: "012345-6789AB-CDEF01", BudgetID: "budget-1"}
}

func validBudgetToken(context.Context, string, string) (*idtoken.Payload, error) {
	return &idtoken.Payload{Issuer: "https://accounts.google.com", Audience: testBudgetConfig().Audience, Subject: "123456", Expires: time.Now().Add(time.Hour).Unix(), Claims: map[string]interface{}{"email": testBudgetConfig().ServiceAccount, "email_verified": true}}, nil
}

func budgetBody(t *testing.T, data map[string]interface{}) []byte {
	t.Helper()
	if data == nil {
		data = map[string]interface{}{"budgetDisplayName": "Cloud budget", "costAmount": 180.25, "budgetAmount": 200, "currencyCode": "EUR", "budgetAmountType": "SPECIFIED_AMOUNT", "costIntervalStart": "2026-12-01T00:00:00Z", "alertThresholdExceeded": .9}
	}
	payload, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(map[string]interface{}{"subscription": testBudgetConfig().Subscription, "message": map[string]interface{}{"messageId": "message-1", "data": base64.StdEncoding.EncodeToString(payload), "attributes": map[string]string{"billingAccountId": testBudgetConfig().BillingAccountID, "budgetId": testBudgetConfig().BudgetID, "schemaVersion": "1.0"}}})
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func budgetRequest(handler http.Handler, body []byte, auth string) int {
	r := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "/budget-alerts", bytes.NewReader(body))
	r.Header.Set("Authorization", auth)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	return w.Code
}

func TestBudgetConfigDisabledOrComplete(t *testing.T) {
	if _, enabled, err := readBudgetConfig(func(string) string { return "" }); err != nil || enabled {
		t.Fatalf("empty config: enabled=%v err=%v", enabled, err)
	}
	env := map[string]string{"BUDGET_PUBSUB_AUDIENCE": testBudgetConfig().Audience, "BUDGET_PUBSUB_SERVICE_ACCOUNT": testBudgetConfig().ServiceAccount, "BUDGET_PUBSUB_SUBSCRIPTION": testBudgetConfig().Subscription, "BUDGET_BILLING_ACCOUNT_ID": testBudgetConfig().BillingAccountID, "BUDGET_ID": testBudgetConfig().BudgetID}
	if got, enabled, err := readBudgetConfig(func(k string) string { return env[k] }); err != nil || !enabled || got != testBudgetConfig() {
		t.Fatalf("complete config: %+v %v %v", got, enabled, err)
	}
	for key := range env {
		t.Run(key, func(t *testing.T) {
			if _, _, err := readBudgetConfig(func(k string) string {
				if k == key {
					return ""
				}
				return env[k]
			}); err == nil {
				t.Fatal("partial config accepted")
			}
		})
	}
}

func TestBudgetAuthRejectsBeforeReadingPayload(t *testing.T) {
	for _, tc := range []struct {
		name, auth string
		change     func(*idtoken.Payload)
		failure    bool
	}{
		{name: "missing"}, {name: "basic", auth: "Basic credential"},
		{name: "invalid signature", auth: "Bearer token", failure: true},
		{name: "issuer", auth: "Bearer token", change: func(p *idtoken.Payload) { p.Issuer = "https://attacker.invalid" }},
		{name: "audience", auth: "Bearer token", change: func(p *idtoken.Payload) { p.Audience = "https://other.run.app" }},
		{name: "expired", auth: "Bearer token", change: func(p *idtoken.Payload) { p.Expires = time.Now().Add(-time.Hour).Unix() }},
		{name: "email", auth: "Bearer token", change: func(p *idtoken.Payload) { p.Claims["email"] = "other@project.iam.gserviceaccount.com" }},
		{name: "unverified", auth: "Bearer token", change: func(p *idtoken.Payload) { p.Claims["email_verified"] = false }},
		{name: "string verified", auth: "Bearer token", change: func(p *idtoken.Payload) { p.Claims["email_verified"] = "true" }},
		{name: "subject", auth: "Bearer token", change: func(p *idtoken.Payload) { p.Subject = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			validate := func(ctx context.Context, token, audience string) (*idtoken.Payload, error) {
				if tc.failure {
					return nil, errors.New("invalid token")
				}
				p, _ := validBudgetToken(ctx, token, audience)
				if tc.change != nil {
					tc.change(p)
				}
				return p, nil
			}
			h := newBudgetHandler(testBudgetConfig(), validate, func(context.Context, internal.BudgetAlert) error { t.Error("unauthorized notification"); return nil })
			if got := budgetRequest(h, []byte("invalid body"), tc.auth); got != http.StatusUnauthorized {
				t.Fatalf("status=%d", got)
			}
		})
	}
}

func TestBudgetIdentityAndPayloadBounds(t *testing.T) {
	for _, tc := range []struct {
		name   string
		body   func() []byte
		status int
	}{
		{"subscription", func() []byte {
			return bytes.ReplaceAll(budgetBody(t, nil), []byte(testBudgetConfig().Subscription), []byte("projects/other/subscriptions/other"))
		}, http.StatusBadRequest},
		{"billing account", func() []byte {
			return bytes.ReplaceAll(budgetBody(t, nil), []byte(testBudgetConfig().BillingAccountID), []byte("other-account"))
		}, http.StatusBadRequest},
		{"budget", func() []byte { return bytes.ReplaceAll(budgetBody(t, nil), []byte("budget-1"), []byte("other-budget")) }, http.StatusBadRequest},
		{"schema", func() []byte {
			return bytes.ReplaceAll(budgetBody(t, nil), []byte(`"schemaVersion":"1.0"`), []byte(`"schemaVersion":"2.0"`))
		}, http.StatusBadRequest},
		{"trailing", func() []byte { return append(budgetBody(t, nil), []byte(`{}`)...) }, http.StatusBadRequest},
		{"large", func() []byte { return []byte(strings.Repeat(" ", maxBudgetBody+1)) }, http.StatusRequestEntityTooLarge},
		{"invalid base64", func() []byte {
			return []byte(`{"subscription":"projects/project/subscriptions/budget-alerts","message":{"data":"!"}}`)
		}, http.StatusBadRequest},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := newBudgetHandler(testBudgetConfig(), validBudgetToken, func(context.Context, internal.BudgetAlert) error { t.Error("invalid notification"); return nil })
			if got := budgetRequest(h, tc.body(), "Bearer token"); got != tc.status {
				t.Fatalf("status=%d want=%d", got, tc.status)
			}
		})
	}
}

func TestBudgetSilentUpdatesAndIndependentThresholds(t *testing.T) {
	var got []internal.BudgetAlert
	h := newBudgetHandler(testBudgetConfig(), validBudgetToken, func(_ context.Context, a internal.BudgetAlert) error { got = append(got, a); return nil })
	data := map[string]interface{}{"budgetDisplayName": "Cloud budget", "costAmount": 180.25, "budgetAmount": 200, "currencyCode": "EUR", "budgetAmountType": "SPECIFIED_AMOUNT", "costIntervalStart": "2026-12-01T00:00:00Z"}
	post := func() {
		t.Helper()
		if status := budgetRequest(h, budgetBody(t, data), "Bearer token"); status != http.StatusNoContent {
			t.Fatalf("status=%d", status)
		}
	}
	post()
	if len(got) != 0 {
		t.Fatal("below-threshold update notified")
	}
	data["alertThresholdExceeded"] = .9
	post()
	post()
	data["forecastThresholdExceeded"] = .9
	post()
	post()
	data["alertThresholdExceeded"] = 1.0
	post()
	data["costIntervalStart"] = "2027-01-01T00:00:00Z"
	post()
	if len(got) != 5 {
		t.Fatalf("notifications=%d want5 (actual/forecast/threshold/period independent)", len(got))
	}
	if got[0].Basis != "actual" || got[1].Basis != "forecast" {
		t.Fatalf("basis order=%+v", got)
	}
}

func TestBudgetSlackFailureRemainsRetryable(t *testing.T) {
	var calls int
	h := newBudgetHandler(testBudgetConfig(), validBudgetToken, func(context.Context, internal.BudgetAlert) error {
		calls++
		if calls == 1 {
			return errors.New("Slack unavailable")
		}
		return nil
	})
	for _, want := range []int{http.StatusServiceUnavailable, http.StatusNoContent, http.StatusNoContent} {
		if got := budgetRequest(h, budgetBody(t, nil), "Bearer token"); got != want {
			t.Fatalf("status=%d want=%d", got, want)
		}
	}
	if calls != 2 {
		t.Fatalf("send calls=%d want2", calls)
	}
}

func TestBudgetConcurrentDuplicatesSendOnce(t *testing.T) {
	var calls atomic.Int32
	h := newBudgetHandler(testBudgetConfig(), validBudgetToken, func(context.Context, internal.BudgetAlert) error { calls.Add(1); return nil })
	body := budgetBody(t, nil)
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if got := budgetRequest(h, body, "Bearer token"); got != http.StatusNoContent {
				t.Errorf("status=%d", got)
			}
		})
	}
	wg.Wait()
	if got := calls.Load(); got != 1 {
		t.Fatalf("send calls=%d want1", got)
	}
}

type budgetRoundTripper func(*http.Request) (*http.Response, error)

func (f budgetRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestBudgetGoogleSignatureValidation(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certs, err := json.Marshal(map[string]interface{}{"keys": []map[string]string{{"kty": "RSA", "alg": "RS256", "kid": "fixture", "use": "sig", "n": base64.RawURLEncoding.EncodeToString(key.N.Bytes()), "e": "AQAB"}}})
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: budgetRoundTripper(func(r *http.Request) (*http.Response, error) {
		if r.URL.String() != "https://www.googleapis.com/oauth2/v3/certs" {
			t.Fatalf("unexpected key endpoint: %s", r.URL)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(certs)), Header: http.Header{"Cache-Control": []string{"max-age=3600"}}}, nil
	})}
	validate, err := googleBudgetValidator(context.Background(), client)
	if err != nil {
		t.Fatal(err)
	}
	sign := func(claims map[string]interface{}) string {
		t.Helper()
		header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"fixture","typ":"JWT"}`))
		payload, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		unsigned := header + "." + base64.RawURLEncoding.EncodeToString(payload)
		digest := sha256.Sum256([]byte(unsigned))
		sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
		if err != nil {
			t.Fatal(err)
		}
		return unsigned + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	for _, tc := range []struct {
		name   string
		change func(map[string]interface{})
		tamper bool
		want   int
	}{
		{name: "valid", want: http.StatusNoContent},
		{name: "tampered", tamper: true, want: http.StatusUnauthorized},
		{name: "expired", change: func(c map[string]interface{}) { c["exp"] = time.Now().Add(-time.Hour).Unix() }, want: http.StatusUnauthorized},
		{name: "wrong audience", change: func(c map[string]interface{}) { c["aud"] = "https://other.run.app" }, want: http.StatusUnauthorized},
		{name: "wrong issuer", change: func(c map[string]interface{}) { c["iss"] = "https://other.invalid" }, want: http.StatusUnauthorized},
	} {
		t.Run(tc.name, func(t *testing.T) {
			claims := map[string]interface{}{"iss": "https://accounts.google.com", "aud": testBudgetConfig().Audience, "sub": "123456", "exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "email": testBudgetConfig().ServiceAccount, "email_verified": true}
			if tc.change != nil {
				tc.change(claims)
			}
			token := sign(claims)
			if tc.tamper {
				parts := strings.Split(token, ".")
				if parts[2][0] == 'A' {
					parts[2] = "B" + parts[2][1:]
				} else {
					parts[2] = "A" + parts[2][1:]
				}
				token = strings.Join(parts, ".")
			}
			sends := 0
			h := newBudgetHandler(testBudgetConfig(), validate, func(context.Context, internal.BudgetAlert) error { sends++; return nil })
			if got := budgetRequest(h, budgetBody(t, nil), "Bearer "+token); got != tc.want {
				t.Fatalf("status=%d want=%d", got, tc.want)
			}
			if tc.want != http.StatusNoContent && sends != 0 {
				t.Fatal("unauthenticated request sent Slack notification")
			}
		})
	}
}

func TestBudgetCacheIsBounded(t *testing.T) {
	h := newBudgetHandler(testBudgetConfig(), validBudgetToken, func(context.Context, internal.BudgetAlert) error { return nil })
	for i := range maxBudgetNotifications + 10 {
		a := internal.BudgetAlert{BillingAccountID: "account", BudgetID: "budget", Period: time.Date(2026, 1, i+1, 0, 0, 0, 0, time.UTC).Format(time.RFC3339), Basis: "actual", Threshold: json.Number("0.9")}
		if err := h.deliver(context.Background(), a); err != nil {
			t.Fatal(err)
		}
	}
	if len(h.delivered) != maxBudgetNotifications || len(h.order) != maxBudgetNotifications {
		t.Fatalf("unbounded cache: %d / %d", len(h.delivered), len(h.order))
	}
}

func TestBudgetPartialDeliveryRetriesOnlyUnsentBasis(t *testing.T) {
	calls := map[string]int{}
	h := newBudgetHandler(testBudgetConfig(), validBudgetToken, func(_ context.Context, a internal.BudgetAlert) error {
		calls[a.Basis]++
		if a.Basis == "forecast" && calls[a.Basis] == 1 {
			return errors.New("temporary Slack error")
		}
		return nil
	})
	data := map[string]interface{}{"budgetDisplayName": "Cloud budget", "costAmount": 180.25, "budgetAmount": 200, "currencyCode": "EUR", "budgetAmountType": "SPECIFIED_AMOUNT", "costIntervalStart": "2026-12-01T00:00:00Z", "alertThresholdExceeded": .9, "forecastThresholdExceeded": 1}
	for _, want := range []int{http.StatusServiceUnavailable, http.StatusNoContent, http.StatusNoContent} {
		if got := budgetRequest(h, budgetBody(t, data), "Bearer token"); got != want {
			t.Fatalf("status=%d want=%d", got, want)
		}
	}
	if calls["actual"] != 1 || calls["forecast"] != 2 {
		t.Fatalf("delivery attempts=%v", calls)
	}
}

func TestBudgetMalformedDataNeverNotifies(t *testing.T) {
	for _, tc := range []struct {
		name, key string
		value     interface{}
	}{
		{"empty name", "budgetDisplayName", ""}, {"long name", "budgetDisplayName", strings.Repeat("a", 257)},
		{"bad date", "costIntervalStart", "today"}, {"bad currency", "currencyCode", "<!channel>"},
		{"missing cost", "costAmount", nil}, {"bad amount type", "budgetAmountType", "unknown"},
		{"zero amount", "budgetAmount", 0}, {"negative threshold", "alertThresholdExceeded", -.5},
		{"nonnumeric threshold", "alertThresholdExceeded", "NaN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data := map[string]interface{}{"budgetDisplayName": "Cloud budget", "costAmount": 180.25, "budgetAmount": 200, "currencyCode": "EUR", "budgetAmountType": "SPECIFIED_AMOUNT", "costIntervalStart": "2026-12-01T00:00:00Z", "alertThresholdExceeded": .9}
			data[tc.key] = tc.value
			h := newBudgetHandler(testBudgetConfig(), validBudgetToken, func(context.Context, internal.BudgetAlert) error { t.Error("malformed notification sent"); return nil })
			if got := budgetRequest(h, budgetBody(t, data), "Bearer token"); got != http.StatusBadRequest {
				t.Fatalf("status=%d", got)
			}
		})
	}
}
