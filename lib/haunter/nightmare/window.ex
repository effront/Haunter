defmodule Haunter.Nightmare.Window do
  defstruct window_seconds: 300,
            lateness_seconds: 60,
            max_keys: 100_000,
            groups: %{},
            watermark: nil

  def new(opts \\ []) do
    %__MODULE__{
      window_seconds: Keyword.get(opts, :window_seconds, 300),
      lateness_seconds: Keyword.get(opts, :lateness_seconds, 60),
      max_keys: Keyword.get(opts, :max_keys, 100_000)
    }
  end

  def new(start_time, window_seconds) do
    %__MODULE__{
      window_seconds: window_seconds,
      watermark: start_time
    }
  end

  def add(%__MODULE__{} = window, event) do
    group_key = Map.get(event, :group_key)
    occurred_at = Map.get(event, :occurred_at)

    cond do
      window.watermark != nil and too_late?(window, occurred_at) ->
        {window, [{:rejected, :too_late}]}

      map_size(window.groups) >= window.max_keys and not Map.has_key?(window.groups, group_key) ->
        {window, [{:rejected, :max_keys_reached}]}

      true ->
        events = Map.get(window.groups, group_key, [])
        new_groups = Map.put(window.groups, group_key, events ++ [event])
        new_watermark = advance(window.watermark, occurred_at)
        {%{window | groups: new_groups, watermark: new_watermark}, []}
    end
  end

  def peek_groups(%__MODULE__{groups: groups}) do
    Map.new(groups, fn {key, events} -> {key, events} end)
  end

  def advance_watermark(%__MODULE__{} = window, new_time) do
    cutoff = DateTime.add(new_time, -(window.window_seconds + window.lateness_seconds), :second)

    {emitted, remaining} =
      Enum.split_with(window.groups, fn {_key, events} ->
        Enum.all?(events, fn e ->
          DateTime.compare(Map.get(e, :occurred_at), cutoff) == :lt
        end)
      end)

    emitted_events = Enum.flat_map(emitted, fn {_key, events} -> events end)
    new_groups = Map.new(remaining)

    {%{window | groups: new_groups, watermark: new_time}, emitted_events}
  end

  defp too_late?(%{watermark: wm, lateness_seconds: lateness}, occurred_at) do
    cutoff = DateTime.add(wm, -lateness, :second)
    DateTime.compare(occurred_at, cutoff) == :lt
  end

  defp advance(nil, dt), do: dt

  defp advance(current, dt) do
    if DateTime.compare(dt, current) == :gt, do: dt, else: current
  end
end
