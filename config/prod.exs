import Config

config :haunter, Haunter.Repo, pool_size: String.to_integer(System.get_env("POOL_SIZE") || "20")

config :logger, level: :info
