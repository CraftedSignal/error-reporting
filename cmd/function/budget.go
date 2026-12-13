package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/api/idtoken"
	"google.golang.org/api/option"

	"github.com/craftedsignal/error-reporting/internal"
)

const maxBudgetBody = 32 << 10
const maxBudgetNotifications = 256

type budgetConfig struct {
	Audience, ServiceAccount, Subscription, BillingAccountID, BudgetID string
}

var budgetSubscription = regexp.MustCompile(`^projects/[a-zA-Z0-9._:-]+/subscriptions/[a-zA-Z0-9._~-]+$`)
var budgetCurrency = regexp.MustCompile(`^[A-Z]{3}$`)

func readBudgetConfig(getenv func(string) string) (budgetConfig, bool, error) {
	c := budgetConfig{getenv("BUDGET_PUBSUB_AUDIENCE"), getenv("BUDGET_PUBSUB_SERVICE_ACCOUNT"), getenv("BUDGET_PUBSUB_SUBSCRIPTION"), getenv("BUDGET_BILLING_ACCOUNT_ID"), getenv("BUDGET_ID")}
	fields := []string{c.Audience, c.ServiceAccount, c.Subscription, c.BillingAccountID, c.BudgetID}
	configured := 0
	for _, value := range fields {
		if value != "" {
			configured++
		}
		if len(value) > 512 || strings.TrimSpace(value) != value {
			return c, false, errors.New("invalid budget notification configuration")
		}
	}
	if configured == 0 {
		return c, false, nil
	}
	u, err := url.Parse(c.Audience)
	if configured != len(fields) || err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") ||
		!strings.HasSuffix(c.ServiceAccount, ".iam.gserviceaccount.com") || strings.Count(c.ServiceAccount, "@") != 1 || !budgetSubscription.MatchString(c.Subscription) || strings.ContainsAny(c.BillingAccountID+c.BudgetID, "/ \t\r\n") {
		return c, false, errors.New("budget notification configuration must contain all five valid identity values")
	}
	return c, true, nil
}

type budgetValidator func(context.Context, string, string) (*idtoken.Payload, error)
type budgetNotify func(context.Context, internal.BudgetAlert) error

func googleBudgetValidator(ctx context.Context, client *http.Client) (budgetValidator, error) {
	validator, err := idtoken.NewValidator(ctx, option.WithHTTPClient(client))
	if err != nil {
		return nil, err
	}
	return validator.Validate, nil
}

type budgetHandler struct {
	config    budgetConfig
	validate  budgetValidator
	notify    budgetNotify
	mu        sync.Mutex
	delivered map[string]bool
	order     []string
}

func newBudgetHandler(config budgetConfig, validate budgetValidator, notify budgetNotify) *budgetHandler {
	return &budgetHandler{config: config, validate: validate, notify: notify, delivered: make(map[string]bool)}
}

func (h *budgetHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	auth := r.Header.Values("Authorization")
	if len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") || len(auth[0]) > 16<<10 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	token := strings.TrimPrefix(auth[0], "Bearer ")
	p, err := h.validate(ctx, token, h.config.Audience)
	if err != nil || p == nil || p.Audience != h.config.Audience || (p.Issuer != "https://accounts.google.com" && p.Issuer != "accounts.google.com") || p.Subject == "" || p.Expires <= time.Now().Unix() || p.IssuedAt > time.Now().Add(time.Minute).Unix() || p.Claims["email"] != h.config.ServiceAccount || p.Claims["email_verified"] != true {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxBudgetBody))
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			http.Error(w, "request too large", http.StatusRequestEntityTooLarge)
		} else {
			http.Error(w, "bad request", http.StatusBadRequest)
		}
		return
	}
	alerts, err := decodeBudgetAlerts(body, h.config)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	for _, a := range alerts {
		if err := h.deliver(ctx, a); err != nil {
			http.Error(w, "notification unavailable", http.StatusServiceUnavailable)
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// Serialize sends so simultaneous retries cannot notify twice on one instance.
// Only successful sends enter the bounded cache. Restart/instance duplicates
// remain possible: Pub/Sub and Slack do not share an exactly-once transaction.
func (h *budgetHandler) deliver(ctx context.Context, a internal.BudgetAlert) error {
	threshold, _ := new(big.Rat).SetString(a.Threshold.String()) // validated before delivery
	key := strings.Join([]string{a.BillingAccountID, a.BudgetID, a.Period, a.Basis, threshold.RatString()}, "\x00")
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.delivered[key] {
		return nil
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := h.notify(ctx, a); err != nil {
		return err
	}
	if len(h.order) == maxBudgetNotifications {
		delete(h.delivered, h.order[0])
		h.order = h.order[1:]
	}
	h.delivered[key] = true
	h.order = append(h.order, key)
	return nil
}

func decodeBudgetAlerts(body []byte, c budgetConfig) ([]internal.BudgetAlert, error) {
	var envelope struct {
		Subscription string `json:"subscription"`
		Message      struct {
			Data       string            `json:"data"`
			Attributes map[string]string `json:"attributes"`
		} `json:"message"`
	}
	if err := decodeBudgetJSON(body, &envelope); err != nil {
		return nil, err
	}
	attrs := envelope.Message.Attributes
	if envelope.Subscription != c.Subscription || attrs["billingAccountId"] != c.BillingAccountID || attrs["budgetId"] != c.BudgetID || attrs["schemaVersion"] != "1.0" {
		return nil, errors.New("unexpected budget identity")
	}
	data, err := base64.StdEncoding.Strict().DecodeString(envelope.Message.Data)
	if err != nil {
		return nil, err
	}
	var payload struct {
		Name       string       `json:"budgetDisplayName"`
		Cost       json.Number  `json:"costAmount"`
		Amount     json.Number  `json:"budgetAmount"`
		Period     string       `json:"costIntervalStart"`
		Currency   string       `json:"currencyCode"`
		AmountType string       `json:"budgetAmountType"`
		Actual     *json.Number `json:"alertThresholdExceeded"`
		Forecast   *json.Number `json:"forecastThresholdExceeded"`
	}
	if err := decodeBudgetJSON(data, &payload); err != nil {
		return nil, err
	}
	period, err := time.Parse(time.RFC3339, payload.Period)
	if err != nil || period.IsZero() || len(payload.Name) == 0 || len(payload.Name) > 256 || !budgetCurrency.MatchString(payload.Currency) || !validBudgetNumber(payload.Cost, false) || !validBudgetNumber(payload.Amount, true) {
		return nil, errors.New("invalid budget payload")
	}
	if payload.AmountType != "SPECIFIED_AMOUNT" && payload.AmountType != "LAST_MONTH_COST" && payload.AmountType != "LAST_PERIODS_COST" {
		return nil, errors.New("unknown budget amount type")
	}
	var alerts []internal.BudgetAlert
	for _, entry := range []struct {
		basis     string
		threshold *json.Number
	}{{"actual", payload.Actual}, {"forecast", payload.Forecast}} {
		if entry.threshold == nil {
			continue
		}
		if !validBudgetNumber(*entry.threshold, true) {
			return nil, errors.New("invalid budget threshold")
		}
		alerts = append(alerts, internal.BudgetAlert{BillingAccountID: c.BillingAccountID, BudgetID: c.BudgetID, DisplayName: payload.Name, Period: period.UTC().Format(time.RFC3339), Currency: payload.Currency, Basis: entry.basis, Cost: payload.Cost, Amount: payload.Amount, Threshold: *entry.threshold})
	}
	return alerts, nil
}

func validBudgetNumber(n json.Number, positive bool) bool {
	if len(n) == 0 || len(n) > 64 {
		return false
	}
	f, err := strconv.ParseFloat(n.String(), 64)
	return err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && (!positive || f > 0)
}

func decodeBudgetJSON(data []byte, value interface{}) error {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.UseNumber()
	if err := decoder.Decode(value); err != nil {
		return err
	}
	if err := decoder.Decode(new(interface{})); err != io.EOF {
		return fmt.Errorf("unexpected trailing JSON")
	}
	return nil
}
