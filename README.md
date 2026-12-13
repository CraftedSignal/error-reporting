# CraftedSignal Error Reporting

A Cloud Run service that receives encrypted error reports from CraftedSignal
deployments, decrypts and deduplicates them, and sends error notifications
directly to Slack.

## How it works

- The platform converts its embedded Ed25519 public license key to a Curve25519
  public key and uses NaCl sealed-box encryption to encrypt report batches.
- The ingestor holds the matching Ed25519 private key, derives the Curve25519
  private key, and decrypts the reports received at `/logs`.
- Repeated notifications are suppressed for five minutes. Slack alerts include
  the triggering message, diagnostic attributes, build, and runtime context.

## Configuration

Set these environment variables via Secret Manager in Terraform:

- `ERROR_REPORTING_PRIVATE_KEYS` — comma-separated Ed25519 expanded private keys
  (64 bytes each, hex or base64). The first key is `v1`, the second `v2`, etc.
- `SLACK_WEBHOOK_URL` — Slack incoming webhook URL or bot token.
- `SLACK_CHANNEL` — channel ID or name when using a bot token.

## Local testing

```bash
make test
make run
```

Then POST an encrypted payload to `http://localhost:8080/logs`.

## Cloud Billing budget notifications

The same service optionally accepts wrapped Pub/Sub push requests at
`POST /budget-alerts`. It verifies Google's ID-token signature, expiry, issuer,
audience and the verified email of the dedicated push service account. It then
checks the exact subscription, billing account, budget ID and schema `1.0`.
The existing encrypted `/logs` endpoint keeps its existing behavior.

Set all five nonsecret environment variables together; leaving all empty disables
the budget route. Partial or malformed configuration prevents startup:

| Variable | Value |
| --- | --- |
| `BUDGET_PUBSUB_AUDIENCE` | Cloud Run service URI, or an explicitly configured Cloud Run custom audience, without `/budget-alerts`; identical to the push subscription's OIDC audience. |
| `BUDGET_PUBSUB_SERVICE_ACCOUNT` | Dedicated push service account email. |
| `BUDGET_PUBSUB_SUBSCRIPTION` | Full `projects/PROJECT/subscriptions/SUBSCRIPTION` resource name. |
| `BUDGET_BILLING_ACCOUNT_ID` | Bare Cloud Billing account ID. |
| `BUDGET_ID` | Budget UUID within that account. |

Use the existing `SLACK_WEBHOOK_URL` and `SLACK_CHANNEL`. Configure the push
endpoint as the Cloud Run URI plus `/budget-alerts`, retain the standard Pub/Sub
JSON wrapper, and restrict publishing on the topic to the Cloud Billing service.
This application check is required even if the public encrypted-report endpoint
uses Cloud Run's `allUsers` invoker grant. IAM alone does not isolate a route.

Notifications without `alertThresholdExceeded` or `forecastThresholdExceeded`
are acknowledged silently. Each present threshold produces a separate actual
or forecast alert using Google's supplied value; the handler does not calculate
forecasts or configure email recipients, budgets, or threshold rules. The payload
and envelope together are limited to 32 KiB. Invalid identities or payloads are
rejected, and a Slack delivery failure returns `503` so Pub/Sub can retry.

Successful sends are suppressed by account, budget, period, actual/forecast basis
and numeric threshold in a serialized, bounded 256-entry memory cache. This is
**best-effort suppression**: cold starts, multiple instances, cache eviction and
a delivery whose response is lost can produce duplicates. Slack and Pub/Sub have
no shared exactly-once transaction. Failed sends never enter the cache; a partial
actual/forecast success is retained while the remaining notification retries.
No durable store, new service, or customer-facing notification is introduced.

See Google's [budget notification format](https://docs.cloud.google.com/billing/docs/how-to/budgets-programmatic-notifications)
and [authenticated Pub/Sub push](https://docs.cloud.google.com/pubsub/docs/authenticate-push-subscriptions).

## Deployment

The companion Terraform module lives in
`../infrastructure/terraform/modules/error_reporting/`.

The Docker image contains the `/function` ingestor binary. Its `/healthz`
endpoint provides the Cloud Run readiness probe.
