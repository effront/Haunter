defmodule Haunter.MixProject do
  use Mix.Project

  @version "0.1.0"

  def project do
    [
      app: :haunter,
      version: @version,
      elixir: "~> 1.18",
      elixirc_paths: elixirc_paths(Mix.env()),
      start_permanent: Mix.env() == :prod,
      aliases: aliases(),
      deps: deps(),
      dialyzer: [plt_add_apps: [:mix, :ex_unit]],
      preferred_cli_env: [
        "test.all": :test,
        "test.integration": :test,
        "test.property": :test
      ]
    ]
  end

  def application do
    [
      extra_applications: [:logger, :runtime_tools, :crypto],
      mod: {Haunter.Application, []}
    ]
  end

  defp elixirc_paths(:test), do: ["lib", "test/support"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      # Database
      {:ecto_sql, "~> 3.9"},
      {:postgrex, ">= 0.0.0"},

      # Processing pipeline
      {:broadway, "~> 1.0"},

      # Web (optional - for API and future LiveView)
      {:plug_cowboy, "~> 2.6"},
      {:plug, "~> 1.14"},
      {:jason, "~> 1.4"},

      # HTTP client
      {:req, "~> 0.3"},

      # YAML parsing (for detection rules)
      {:yaml_elixir, "~> 2.9"},

      # Telemetry
      {:telemetry, "~> 1.2"},
      {:telemetry_metrics, "~> 0.6"},
      {:telemetry_poller, "~> 1.0"},

      # UUID
      {:elixir_uuid, "~> 1.2"},

      # Dev/Test
      {:credo, "~> 1.7", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.3", only: [:dev, :test], runtime: false},
      {:stream_data, "~> 0.5", only: [:test]},
      {:mox, "~> 1.0", only: :test},
      {:bypass, "~> 2.1", only: :test}
    ]
  end

  defp aliases do
    [
      setup: ["deps.get", "ecto.setup"],
      "ecto.setup": ["ecto.create", "ecto.migrate", "run priv/repo/seeds.exs"],
      "ecto.reset": ["ecto.drop", "ecto.setup"],
      test: ["ecto.create --quiet", "ecto.migrate --quiet", "test"],
      "test.all": ["test --include integration --include property"],
      "test.integration": ["test --only integration"],
      "test.property": ["test --only property"]
    ]
  end
end
