import Config

config :haunter, Haunter.Repo,
  database: "haunter_test#{System.get_env("MIX_TEST_PARTITION")}",
  pool: Ecto.Adapters.SQL.Sandbox,
  pool_size: 10

config :logger, level: :warning

config :haunter, :api_keys, %{
  "test-api-key-valid" => %{
    tenant_id: "test-tenant",
    roles: ["analyst"],
    permissions: ["events:read", "alerts:read", "incidents:write"]
  }
}
