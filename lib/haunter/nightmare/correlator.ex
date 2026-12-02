defmodule Haunter.Nightmare.Correlator do
  use GenServer

  alias Haunter.Nightmare.Window

  @cleanup_interval_ms 30_000
  @default_window_seconds 300
  @default_lateness_seconds 60
  @max_state_keys 100_000

  defstruct [:windows, :config, :groups, :seen, :rule]

  # --- Pure functional API ---

  def new(rule) when is_map(rule) do
    %__MODULE__{
      windows: %{},
      config: %{
        window_seconds: Map.get(rule, :window_seconds, @default_window_seconds),
        lateness_seconds: @default_lateness_seconds,
        max_keys: @max_state_keys
      },
      groups: %{},
      seen: MapSet.new(),
      rule: rule
    }
  end

  def process(%__MODULE__{} = correlator, event) do
    event_id = Map.get(event, :event_id)

    if MapSet.member?(correlator.seen, event_id) do
      {:ok, correlator}
    else
      group_key = extract_group_key_fn(event, correlator.rule.group_by)
      correlator = %{correlator | seen: MapSet.put(correlator.seen, event_id)}

      events_in_group = Map.get(correlator.groups, group_key, [])

      window_start =
        DateTime.add(Map.get(event, :occurred_at), -correlator.config.window_seconds, :second)

      updated_events =
        [event | events_in_group]
        |> Enum.filter(fn e ->
          DateTime.compare(Map.get(e, :occurred_at), window_start) != :lt
        end)

      correlator = %{correlator | groups: Map.put(correlator.groups, group_key, updated_events)}
      threshold = Map.get(correlator.rule, :count_gte, :infinity)

      if is_integer(threshold) and length(updated_events) >= threshold do
        incident = %{
          group_key: group_key,
          event_count: length(updated_events),
          event_ids: Enum.map(updated_events, &Map.get(&1, :event_id)),
          triggered_at: DateTime.utc_now()
        }

        {:incident, correlator, incident}
      else
        {:ok, correlator}
      end
    end
  end

  def event_count(%__MODULE__{} = correlator, group_key_part) do
    correlator.groups
    |> Enum.filter(fn {key, _} -> String.contains?(key, group_key_part) end)
    |> Enum.map(fn {_, events} -> length(events) end)
    |> Enum.sum()
  end

  def group_count(%__MODULE__{} = correlator) do
    map_size(correlator.groups)
  end

  def evict_expired(%__MODULE__{} = correlator, now) do
    window_seconds = correlator.config.window_seconds
    cutoff = DateTime.add(now, -window_seconds, :second)

    new_groups =
      correlator.groups
      |> Enum.map(fn {key, events} ->
        filtered =
          Enum.filter(events, fn e ->
            DateTime.compare(Map.get(e, :occurred_at), cutoff) != :lt
          end)

        {key, filtered}
      end)
      |> Enum.reject(fn {_, events} -> events == [] end)
      |> Map.new()

    %{correlator | groups: new_groups}
  end

  defp extract_group_key_fn(event, group_keys) do
    values =
      Enum.map(group_keys, fn key ->
        path = String.split(to_string(key), ".")
        resolve_path_fn(event, path)
      end)

    Enum.join(values, ":")
  end

  defp resolve_path_fn(map, [key]) when is_map(map) do
    to_string(Map.get(map, key) || Map.get(map, String.to_existing_atom(key), ""))
  rescue
    ArgumentError -> ""
  end

  defp resolve_path_fn(map, [key | rest]) when is_map(map) do
    val =
      Map.get(map, key) ||
        try do
          Map.get(map, String.to_existing_atom(key))
        rescue
          ArgumentError -> nil
        end

    if is_map(val), do: resolve_path_fn(val, rest), else: ""
  end

  defp resolve_path_fn(_, _), do: ""

  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: opts[:name] || __MODULE__)
  end

  def process_event(correlation) do
    GenServer.cast(__MODULE__, {:process_event, correlation})
  end

  def get_state do
    GenServer.call(__MODULE__, :get_state)
  end

  @impl true
  def init(opts) do
    config = %{
      window_seconds: Keyword.get(opts, :window_seconds, @default_window_seconds),
      lateness_seconds: Keyword.get(opts, :lateness_seconds, @default_lateness_seconds),
      max_keys: Keyword.get(opts, :max_keys, @max_state_keys)
    }

    schedule_cleanup()
    {:ok, %__MODULE__{windows: %{}, config: config}}
  end

  @impl true
  def handle_cast({:process_event, correlation}, state) do
    event = correlation.event
    rule = correlation.rule
    group_keys = correlation.group_keys
    window_seconds = correlation.window_seconds || state.config.window_seconds

    group_key = extract_group_key(event, group_keys)
    state_key = {rule.id, group_key}

    window =
      Map.get(state.windows, state_key) ||
        Window.new(
          window_seconds: window_seconds,
          lateness_seconds: state.config.lateness_seconds
        )

    event_with_group = Map.put(event, :group_key, group_key)

    {updated_window, emissions} = Window.add(window, event_with_group)

    alerts =
      if emissions == [] do
        groups = Window.peek_groups(updated_window)
        event_count = length(Map.get(groups, group_key, []))
        check_threshold(event_count, rule)
      else
        for {:rejected, :too_late} <- emissions do
          :telemetry.execute([:haunter, :nightmare, :late_event], %{count: 1}, %{rule_id: rule.id})
        end

        []
      end

    new_windows = Map.put(state.windows, state_key, updated_window)
    emit_alerts(alerts)
    {:noreply, %{state | windows: new_windows}}
  end

  @impl true
  def handle_call(:get_state, _from, state) do
    summary = %{
      window_count: map_size(state.windows),
      config: state.config
    }

    {:reply, summary, state}
  end

  @impl true
  def handle_info(:cleanup, state) do
    now = DateTime.utc_now()

    new_windows =
      state.windows
      |> Enum.map(fn {key, window} ->
        {updated, _emitted} = Window.advance_watermark(window, now)
        {key, updated}
      end)
      |> Enum.reject(fn {_key, window} -> Window.peek_groups(window) == %{} end)
      |> Map.new()

    new_windows = enforce_cardinality(new_windows, state.config.max_keys)

    schedule_cleanup()
    {:noreply, %{state | windows: new_windows}}
  end

  defp extract_group_key(event, group_keys) do
    values =
      Enum.map(group_keys, fn key ->
        path = String.split(to_string(key), ".")
        Haunter.Phantom.Engine.resolve_path(event, path)
      end)

    Enum.join(values, ":")
  end

  defp check_threshold(event_count, rule) do
    aggregate = rule.aggregate
    if is_nil(aggregate), do: throw(:no_aggregate)

    cond do
      aggregate[:count_gte] && event_count >= aggregate.count_gte ->
        [build_correlation_alert(rule, :threshold_reached, event_count)]

      true ->
        []
    end
  end

  defp build_correlation_alert(rule, reason, count) do
    %{
      alert_id: UUID.uuid4(),
      rule_id: rule.id,
      rule_version: rule.version,
      rule_hash: rule.hash,
      severity: rule.severity,
      event_ids: [],
      evidence: %{
        correlation_type: reason,
        event_count: count
      },
      status: "new",
      created_at: DateTime.utc_now()
    }
  end

  defp emit_alerts([]), do: :ok

  defp emit_alerts(alerts) do
    for alert <- alerts do
      :telemetry.execute([:haunter, :nightmare, :correlated_alert], %{count: 1}, %{
        rule_id: alert.rule_id,
        severity: alert.severity
      })
    end

    try do
      Haunter.Nightmare.IncidentGrouper.process_alerts(alerts)
    rescue
      _ -> :ok
    catch
      :exit, _ -> :ok
    end
  end

  defp enforce_cardinality(windows, max_keys) when map_size(windows) <= max_keys, do: windows

  defp enforce_cardinality(windows, max_keys) do
    windows
    |> Enum.sort_by(fn {_key, window} ->
      case window.watermark do
        %DateTime{} = dt -> DateTime.to_unix(dt)
        _ -> 0
      end
    end)
    |> Enum.take(max_keys)
    |> Map.new()
  end

  defp schedule_cleanup do
    Process.send_after(self(), :cleanup, @cleanup_interval_ms)
  end
end
