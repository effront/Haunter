defmodule Haunter.Revenant.Replay do
  import Ecto.Query

  alias Haunter.Phantom.{Compiler, Engine, RuleStore}

  def create_run(params) do
    with {:ok, run_id} <- validate_params(params),
         {:ok, rules} <- resolve_rules(params),
         {:ok, events} <- select_events(params) do
      run = %{
        run_id: run_id,
        input_manifest: build_manifest(params, events),
        rule_hashes: Enum.map(rules, & &1.hash),
        status: "running",
        started_at: DateTime.utc_now()
      }

      persist_run(run)
      results = execute_replay(events, rules, run_id)
      complete_run(run_id, results)

      {:ok, run_id, results}
    end
  end

  def compare(run_id) do
    with {:ok, replay_results} <- get_replay_results(run_id),
         {:ok, active_results} <- run_against_active(run_id) do
      replay_set = MapSet.new(replay_results, &alert_key/1)
      active_set = MapSet.new(active_results, &alert_key/1)

      %{
        new: MapSet.difference(active_set, replay_set) |> MapSet.to_list(),
        removed: MapSet.difference(replay_set, active_set) |> MapSet.to_list(),
        unchanged: MapSet.intersection(replay_set, active_set) |> MapSet.to_list()
      }
    end
  end

  defp validate_params(params) do
    cond do
      not Map.has_key?(params, :from) -> {:error, :missing_from}
      not Map.has_key?(params, :to) -> {:error, :missing_to}
      true -> {:ok, UUID.uuid4()}
    end
  end

  defp resolve_rules(%{ruleset: "active"}) do
    {:ok, RuleStore.get_active_rules()}
  end

  defp resolve_rules(%{ruleset: "candidate", rules_dir: dir}) do
    case load_rules_from_dir(dir) do
      {:ok, rules} -> {:ok, rules}
      {:error, _} = err -> err
    end
  end

  defp resolve_rules(%{rules: rules}) when is_list(rules) do
    {:ok, rules}
  end

  defp resolve_rules(_) do
    {:ok, RuleStore.get_active_rules()}
  end

  defp select_events(%{from: from, to: to} = params) do
    source_filter = Map.get(params, :source_id)

    query =
      from(e in "events",
        where: e.occurred_at >= ^from and e.occurred_at <= ^to,
        order_by: [asc: e.occurred_at],
        select: e.payload
      )

    query =
      if source_filter do
        from(e in query, where: e.source_id == ^source_filter)
      else
        query
      end

    events =
      try do
        Haunter.Repo.all(query)
        |> Enum.map(fn payload ->
          case Jason.decode(payload) do
            {:ok, event} -> event
            _ -> nil
          end
        end)
        |> Enum.reject(&is_nil/1)
      rescue
        _ -> []
      end

    {:ok, events}
  end

  defp execute_replay(events, rules, run_id) do
    Enum.flat_map(events, fn event ->
      matches = Engine.evaluate(event, rules)

      Enum.map(matches, fn {rule, evidence} ->
        %{
          replay_run_id: run_id,
          alert_id: UUID.uuid4(),
          rule_id: rule.id,
          rule_version: rule.version,
          rule_hash: rule.hash,
          severity: rule.severity,
          event_id: Map.get(event, "event_id") || Map.get(event, :event_id),
          evidence: evidence,
          created_at: DateTime.utc_now()
        }
      end)
    end)
  end

  defp build_manifest(params, events) do
    %{
      from: params.from,
      to: params.to,
      source_id: Map.get(params, :source_id),
      event_count: length(events),
      created_at: DateTime.utc_now()
    }
  end

  defp persist_run(run) do
    now = DateTime.utc_now()

    try do
      Haunter.Repo.insert_all("replay_runs", [
        %{
          id: Ecto.UUID.generate(),
          run_id: run.run_id,
          status: run.status,
          input_manifest: Jason.encode!(run.input_manifest),
          rule_hashes: run.rule_hashes,
          started_at: run.started_at,
          inserted_at: now,
          updated_at: now
        }
      ])
    rescue
      _ -> :ok
    end
  end

  defp complete_run(run_id, results) do
    now = DateTime.utc_now()

    try do
      Haunter.Repo.update_all(
        from(r in "replay_runs", where: r.run_id == ^run_id),
        set: [
          status: "completed",
          result_count: length(results),
          completed_at: now,
          updated_at: now
        ]
      )
    rescue
      _ -> :ok
    end
  end

  defp get_replay_results(run_id) do
    try do
      results =
        Haunter.Repo.all(
          from(r in "replay_results",
            where: r.replay_run_id == ^run_id,
            select: %{
              rule_id: r.rule_id,
              event_id: r.event_id,
              severity: r.severity
            }
          )
        )

      {:ok, results}
    rescue
      _ -> {:ok, []}
    end
  end

  defp run_against_active(run_id) do
    with {:ok, run} <- get_run(run_id) do
      manifest = Jason.decode!(run.input_manifest)
      from = manifest["from"]
      to = manifest["to"]
      rules = RuleStore.get_active_rules()

      {:ok, events} = select_events(%{from: from, to: to, source_id: manifest["source_id"]})
      results = execute_replay(events, rules, "comparison")
      {:ok, Enum.map(results, &Map.take(&1, [:rule_id, :event_id, :severity]))}
    end
  end

  defp get_run(run_id) do
    try do
      case Haunter.Repo.one(from(r in "replay_runs", where: r.run_id == ^run_id)) do
        nil -> {:error, :not_found}
        run -> {:ok, run}
      end
    rescue
      _ -> {:error, :not_found}
    end
  end

  defp alert_key(result) do
    {result[:rule_id] || result.rule_id, result[:event_id] || result.event_id}
  end

  defp load_rules_from_dir(dir) do
    files = Path.wildcard(Path.join(dir, "**/*.{yaml,yml}"))

    results = Enum.map(files, &Compiler.compile_file/1)
    errors = for {:error, e} <- results, do: e

    if errors == [] do
      {:ok, for({:ok, r} <- results, do: r)}
    else
      {:error, {:compilation_errors, errors}}
    end
  end
end
