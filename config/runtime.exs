import Config

if config_env() == :prod do
  database_url =
    System.get_env("DATABASE_URL") ||
      raise "DATABASE_URL environment variable is not set"

  config :haunter, Haunter.Repo,
    url: database_url,
    pool_size: String.to_integer(System.get_env("POOL_SIZE") || "20")

  secret_key_base =
    System.get_env("SECRET_KEY_BASE") ||
      raise "SECRET_KEY_BASE environment variable is not set"

  config :haunter, HaunterApi.Endpoint,
    port: String.to_integer(System.get_env("PORT") || "4000"),
    secret_key_base: secret_key_base

  if artex_base_url = System.get_env("ARTEX_BASE_URL") do
    config :haunter, :artex,
      base_url: artex_base_url,
      api_key: System.get_env("ARTEX_API_KEY"),
      timeout: String.to_integer(System.get_env("ARTEX_TIMEOUT") || "30000"),
      max_retries: String.to_integer(System.get_env("ARTEX_MAX_RETRIES") || "3")
  end
end
