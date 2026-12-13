package internal

import (
	"context"
	"encoding/json"
	"fmt"
)

// BudgetAlert is one configured actual or forecast threshold for one budget period.
type BudgetAlert struct {
	BillingAccountID, BudgetID, DisplayName, Period, Currency, Basis string
	Cost, Amount, Threshold                                          json.Number
}

// NotifyBudget reuses the configured operator Slack destination. It does not
// manufacture a customer error report or change the /logs notification format.
func (n *SlackNotifier) NotifyBudget(ctx context.Context, a BudgetAlert) error {
	if n.webhookURL == "" {
		return fmt.Errorf("slack webhook not configured")
	}
	if n.isBotToken() && n.channel == "" {
		return fmt.Errorf("slack channel not configured for bot token")
	}
	field := func(title, value string) map[string]interface{} {
		return map[string]interface{}{"title": title, "value": slackEscaper.Replace(value), "short": true}
	}
	return n.send(ctx, map[string]interface{}{
		"attachments": []map[string]interface{}{{
			"color": "#ff9900", "title": "Cloud Billing budget alert", "fallback": "Cloud Billing budget threshold exceeded",
			"fields": []map[string]interface{}{
				field("Budget", a.DisplayName), field("Threshold", a.Basis+" >= "+a.Threshold.String()),
				field("Current cost", a.Currency+" "+a.Cost.String()), field("Budget amount", a.Currency+" "+a.Amount.String()),
				field("Period start", a.Period), field("Billing account", a.BillingAccountID),
			},
		}},
	})
}
