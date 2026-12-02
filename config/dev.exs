import Config

config :haunter, Haunter.Repo,
  show_sensitive_data_on_connection_error: true,
  pool_size: 10

config :logger, level: :debug

config :haunter, :api_keys, %{
  "test-api-key-valid" => %{
    tenant_id: "dev-tenant",
    roles: ["analyst", "admin"],
    permissions: [
      "events:read",
      "events:write",
      "alerts:read",
      "incidents:read",
      "incidents:write",
      "rules:read",
      "rules:write",
      "replays:read",
      "replays:write",
      "imports:write"
    ]
  }
}
