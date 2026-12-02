import Config

config :haunter, ecto_repos: [Haunter.Repo]

config :haunter, Haunter.Repo,
  database: "haunter_#{config_env()}",
  username: "lacos",
  password: "password",
  hostname: "localhost",
  port: 5433,
  pool_size: 10

config :haunter, :specter,
  max_batch_size: 500,
  max_message_size: 1_048_576,
  checkpoint_interval_ms: 5_000

config :haunter, :phantom,
  rules_dir: "rules/builtin",
  max_regex_length: 1024,
  regex_timeout_ms: 100

config :haunter, :nightmare,
  default_window_seconds: 300,
  default_lateness_seconds: 60,
  max_state_keys: 100_000,
  state_ttl_seconds: 3600

config :haunter, :eclipse,
  notification_retry_max: 3,
  notification_retry_backoff_ms: 1_000

config :haunter, :graveyard,
  event_retention_days: 30,
  alert_retention_days: 90,
  raw_evidence_retention_days: 7

config :haunter, :oracle,
  priority_weights: %{
    severity: 0.45,
    confidence: 0.25,
    asset_criticality: 0.20,
    exposure: 0.10
  }

config :haunter, HaunterApi.Endpoint,
  port: 4000,
  secret_key_base: "dev-only-secret-key-base-replace-in-prod-with-real-secret"

config :logger, :console,
  format: "$time $metadata[$level] $message\n",
  metadata: [:request_id, :source_id, :tenant_id]

import_config "#{config_env()}.exs"
