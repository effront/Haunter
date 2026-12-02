defmodule Haunter.Shadow.Baseline do
  defstruct threshold: 5,
            window_seconds: 300,
            ttl_seconds: 3600,
            max_entities: 100_000,
            entities: %{}

  def new(opts \\ []) do
    %__MODULE__{
      threshold: Keyword.get(opts, :threshold, 5),
      window_seconds: Keyword.get(opts, :window_seconds, 300),
      ttl_seconds: Keyword.get(opts, :ttl_seconds, 3600),
      max_entities: Keyword.get(opts, :max_entities, 100_000)
    }
  end

  def record(%__MODULE__{} = baseline, event) do
    entity_key = Map.get(event, :entity_key)
    occurred_at = Map.get(event, :occurred_at, DateTime.utc_now())

    if map_size(baseline.entities) >= baseline.max_entities and
         not Map.has_key?(baseline.entities, entity_key) do
      {:rejected, baseline, :max_entities_reached}
    else
      timestamps = Map.get(baseline.entities, entity_key, [])
      cutoff = DateTime.add(occurred_at, -baseline.window_seconds, :second)
      recent = Enum.filter(timestamps, &(DateTime.compare(&1, cutoff) != :lt))
      updated = [occurred_at | recent]
      new_entities = Map.put(baseline.entities, entity_key, updated)
      new_baseline = %{baseline | entities: new_entities}

      if length(updated) >= baseline.threshold do
        alert = %{entity_key: entity_key, count: length(updated), threshold: baseline.threshold}
        {:alert, new_baseline, alert}
      else
        {:ok, new_baseline}
      end
    end
  end

  def record_with_meta(%__MODULE__{} = baseline, event) do
    entity_key = Map.get(event, :entity_key)
    first_seen = not Map.has_key?(baseline.entities, entity_key)

    case record(baseline, event) do
      {:ok, new_baseline} ->
        {:ok, new_baseline, %{first_seen: first_seen}}

      {:alert, new_baseline, alert} ->
        {:alert, new_baseline, alert, %{first_seen: first_seen}}

      other ->
        other
    end
  end

  def evict_expired(%__MODULE__{} = baseline) do
    now = DateTime.utc_now()
    cutoff = DateTime.add(now, -baseline.ttl_seconds, :second)

    new_entities =
      baseline.entities
      |> Enum.map(fn {key, timestamps} ->
        recent = Enum.filter(timestamps, &(DateTime.compare(&1, cutoff) != :lt))
        {key, recent}
      end)
      |> Enum.reject(fn {_key, timestamps} -> timestamps == [] end)
      |> Map.new()

    %{baseline | entities: new_entities}
  end

  def entity_count(%__MODULE__{entities: entities}), do: map_size(entities)

  def stats(%__MODULE__{entities: entities}, entity_key) do
    timestamps = Map.get(entities, entity_key, [])
    count = length(timestamps)
    %{count: count, entity_key: entity_key}
  end
end
