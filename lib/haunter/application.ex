defmodule Haunter.Application do
  @moduledoc false

  use Application

  @impl true
  def start(_type, _args) do
    :ets.new(:haunter_rate_limits, [:named_table, :public, :set, read_concurrency: true])

    port = Application.get_env(:haunter, HaunterApi.Endpoint, [])[:port] || 4000

    children = [
      Haunter.Repo,
      {Registry, keys: :unique, name: Haunter.Registry},
      {Task.Supervisor, name: Haunter.TaskSupervisor},
      Haunter.Phantom.RuleStore,
      {DynamicSupervisor, name: Haunter.SourceSupervisor, strategy: :one_for_one},
      {DynamicSupervisor, name: Haunter.PipelineSupervisor, strategy: :one_for_one},
      {DynamicSupervisor, name: Haunter.CorrelationSupervisor, strategy: :one_for_one},
      {Plug.Cowboy, scheme: :http, plug: HaunterApi.Endpoint, options: [port: port]}
    ]

    opts = [strategy: :one_for_one, name: Haunter.Supervisor]
    Supervisor.start_link(children, opts)
  end
end
