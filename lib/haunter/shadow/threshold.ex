defmodule Haunter.Shadow.Threshold do
  alias Haunter.Shadow.Baseline

  @default_thresholds %{
    "authentication.failure" => %{count: 5, window_seconds: 300},
    "authentication.success" => %{count: 20, window_seconds: 60},
    "access.denied" => %{count: 10, window_seconds: 300}
  }

  def check_brute_force(%Baseline{} = baseline, entity_key, event_type, opts \\ []) do
    threshold_config = get_threshold(event_type, opts)

    case threshold_config do
      nil ->
        :ok

      %{count: threshold_count} ->
        stats = Baseline.stats(baseline, entity_key)

        if stats.count >= threshold_count do
          {:alert, :brute_force,
           %{
             entity_key: entity_key,
             event_type: event_type,
             count: stats.count,
             threshold: threshold_count
           }}
        else
          :ok
        end
    end
  end

  def evaluate(%Baseline{} = baseline, event) do
    entity_key = extract_entity_key(event)
    event_type = Map.get(event, :event_type) || Map.get(event, "event_type")

    if entity_key && event_type do
      case Baseline.record(baseline, %{entity_key: entity_key, occurred_at: DateTime.utc_now()}) do
        {:alert, new_baseline, _alert} ->
          {new_baseline,
           [{:alert, :brute_force, %{entity_key: entity_key, event_type: event_type}}]}

        {:ok, new_baseline} ->
          {new_baseline, []}

        {:rejected, new_baseline, _reason} ->
          {new_baseline, []}
      end
    else
      {baseline, []}
    end
  end

  defp extract_entity_key(event) do
    asset_id = Map.get(event, :asset_id) || Map.get(event, "asset_id")

    source_ip =
      case Map.get(event, :network) || Map.get(event, "network") do
        %{source_ip: ip} -> ip
        %{"source_ip" => ip} -> ip
        _ -> nil
      end

    actor_id =
      case Map.get(event, :actor) || Map.get(event, "actor") do
        %{id: id} -> id
        %{"id" => id} -> id
        _ -> nil
      end

    [asset_id, source_ip, actor_id]
    |> Enum.reject(&is_nil/1)
    |> case do
      [] -> nil
      parts -> Enum.join(parts, ":")
    end
  end

  defp get_threshold(event_type, opts) do
    custom = Keyword.get(opts, :thresholds, %{})
    Map.get(custom, event_type) || Map.get(@default_thresholds, event_type)
  end
end
