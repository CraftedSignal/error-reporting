package internal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBudgetSlackPayloadAndEscaping(t *testing.T) {
	var got struct {
		Attachments []struct {
			Title  string
			Fields []struct{ Title, Value string }
		}
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			t.Error(err)
		}
	}))
	defer server.Close()
	a := BudgetAlert{BillingAccountID: "012345-6789AB-CDEF01", BudgetID: "budget", DisplayName: "Budget <!channel> & `name`", Period: "2026-12-01T00:00:00Z", Currency: "EUR", Basis: "actual", Cost: json.Number("180.25000000001"), Amount: json.Number("200"), Threshold: json.Number("0.9")}
	if err := NewSlackNotifier(server.URL, "").NotifyBudget(context.Background(), a); err != nil {
		t.Fatal(err)
	}
	var values []string
	for _, attachment := range got.Attachments {
		values = append(values, attachment.Title)
		for _, field := range attachment.Fields {
			values = append(values, field.Value)
		}
	}
	text := strings.Join(values, "\n")
	for _, want := range []string{"Cloud Billing budget alert", "180.25000000001", "200", "actual", "0.9", "2026-12-01T00:00:00Z", "&lt;!channel&gt;", "&amp;"} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q: %s", want, text)
		}
	}
	if strings.Contains(text, "<!channel>") || strings.Contains(text, "`name`") {
		t.Fatalf("Slack control characters unescaped: %s", text)
	}
}

func TestBudgetSlackFailure(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }))
	defer server.Close()
	if err := NewSlackNotifier(server.URL, "").NotifyBudget(context.Background(), BudgetAlert{}); err == nil {
		t.Fatal("Slack failure discarded")
	}
	if err := NewSlackNotifier("", "").NotifyBudget(context.Background(), BudgetAlert{}); err == nil {
		t.Fatal("empty destination accepted")
	}
}
