defmodule Haunter.Phantom.RuleStore do
  use GenServer

  alias Haunter.Phantom.Compiler

  @table :haunter_rules

  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: opts[:name] || __MODULE__)
  end

  def get_active_rules do
    :ets.tab2list(@table)
    |> Enum.map(fn {_id, rule} -> rule end)
    |> Enum.filter(&(&1.status in ["active", nil]))
  end

  def get_rule(id) do
    case :ets.lookup(@table, id) do
      [{^id, rule}] -> {:ok, rule}
      [] -> {:error, :not_found}
    end
  end

  def load_rules(rules) when is_list(rules) do
    GenServer.call(__MODULE__, {:load_rules, rules})
  end

  def load_directory(dir) do
    GenServer.call(__MODULE__, {:load_directory, dir})
  end

  def activate_rule(id) do
    GenServer.call(__MODULE__, {:set_status, id, "active"})
  end

  def deactivate_rule(id) do
    GenServer.call(__MODULE__, {:set_status, id, "disabled"})
  end

  def count, do: :ets.info(@table, :size)

  @impl true
  def init(_opts) do
    table = :ets.new(@table, [:named_table, :set, :public, read_concurrency: true])
    {:ok, %{table: table}}
  end

  @impl true
  def handle_call({:load_rules, rules}, _from, state) do
    results =
      Enum.map(rules, fn
        %Haunter.Phantom.Rule{} = rule ->
          :ets.insert(@table, {rule.id, rule})
          {:ok, rule.id}

        definition when is_map(definition) ->
          case Compiler.compile(definition) do
            {:ok, rule} ->
              :ets.insert(@table, {rule.id, rule})
              {:ok, rule.id}

            {:error, _} = err ->
              err
          end
      end)

    {:reply, results, state}
  end

  def handle_call({:load_directory, dir}, _from, state) do
    results =
      Path.wildcard(Path.join(dir, "**/*.{yaml,yml}"))
      |> Enum.map(fn path ->
        case Compiler.compile_file(path) do
          {:ok, rule} ->
            :ets.insert(@table, {rule.id, rule})
            {:ok, rule.id, path}

          {:error, reason} ->
            {:error, reason, path}
        end
      end)

    errors = for {:error, _, _} = e <- results, do: e

    if errors == [] do
      {:reply, {:ok, length(results)}, state}
    else
      loaded = length(results) - length(errors)
      {:reply, {:partial, loaded, errors}, state}
    end
  end

  def handle_call({:set_status, id, status}, _from, state) do
    case :ets.lookup(@table, id) do
      [{^id, rule}] ->
        updated = %{rule | status: status}
        :ets.insert(@table, {id, updated})
        {:reply, :ok, state}

      [] ->
        {:reply, {:error, :not_found}, state}
    end
  end
end
