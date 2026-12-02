defmodule Haunter.Specter.Normalizer do
  @schema_version 1
  @max_message_size Application.compile_env(:haunter, [:specter, :max_message_size], 1_048_576)
  @sensitive_keys ~w(authorization token password secret api_key apikey access_token refresh_token cookie session_id)
  @bearer_re ~r/Bearer\s+\S+/

  def normalize(event) when is_map(event) do
    with :ok <- check_size(event),
         :ok <- check_required(event, :event_type),
         :ok <- check_required(event, :source_id),
         :ok <- check_required(event, :occurred_at),
         {:ok, occurred_at} <- coerce_timestamp(Map.get(event, :occurred_at)) do
      source_id = Map.get(event, :source_id)
      now = DateTime.utc_now()

      normalized = %{
        schema_version: @schema_version,
        event_id: Map.get(event, :event_id) || "evt-#{UUID.uuid4()}",
        source_id: source_id,
        source_event_id: Map.get(event, :source_event_id),
        occurred_at: occurred_at,
        ingested_at: now,
        event_type: Map.get(event, :event_type),
        category: Map.get(event, :category) || derive_category(Map.get(event, :event_type)),
        tenant_id: Map.get(event, :tenant_id),
        asset_id: Map.get(event, :asset_id),
        actor: Map.get(event, :actor),
        network: Map.get(event, :network),
        outcome: Map.get(event, :outcome),
        attributes: redact_map(Map.get(event, :attributes, %{})),
        raw_ref: Map.get(event, :raw_ref),
        tags: Map.get(event, :tags) || [],
        idempotency_key: compute_idempotency_key(event, source_id)
      }

      {:ok, normalized}
    end
  end

  def normalize(_), do: {:error, :not_a_map}

  def normalize(raw, source_id) when is_map(raw) and is_binary(source_id) do
    atom_event =
      raw
      |> Map.new(fn
        {k, v} when is_binary(k) -> {String.to_existing_atom(k), v}
        {k, v} when is_atom(k) -> {k, v}
      end)
      |> Map.put(:source_id, source_id)

    normalize(atom_event)
  rescue
    ArgumentError -> {:error, %{field: :unknown, reason: "invalid field names"}}
  end

  def normalize(_, _), do: {:error, :not_a_map}

  defp check_size(event) do
    size = event |> Jason.encode!() |> byte_size()
    if size > @max_message_size, do: {:error, :oversized}, else: :ok
  end

  defp check_required(event, field) do
    case Map.get(event, field) do
      nil -> {:error, %{field: field, reason: "is required"}}
      "" -> {:error, %{field: field, reason: "must not be empty"}}
      _ -> :ok
    end
  end

  defp coerce_timestamp(%DateTime{} = dt), do: {:ok, DateTime.shift_zone!(dt, "Etc/UTC")}

  defp coerce_timestamp(ts) when is_integer(ts) do
    {:ok, DateTime.from_unix!(ts)}
  end

  defp coerce_timestamp(ts) when is_binary(ts) do
    case DateTime.from_iso8601(ts) do
      {:ok, dt, _offset} -> {:ok, DateTime.shift_zone!(dt, "Etc/UTC")}
      {:error, _} -> {:error, %{field: :occurred_at, reason: "invalid datetime"}}
    end
  end

  defp coerce_timestamp(_), do: {:error, %{field: :occurred_at, reason: "invalid type"}}

  defp derive_category(nil), do: nil

  defp derive_category(event_type) do
    event_type |> String.split(".") |> List.first()
  end

  defp compute_idempotency_key(event, source_id) do
    case Map.get(event, :source_event_id) do
      seid when is_binary(seid) and seid != "" ->
        "#{source_id}:#{seid}"

      _ ->
        stable = Map.drop(event, [:ingested_at, :event_id])
        content = Jason.encode!(stable)
        hash = :crypto.hash(:sha256, "#{source_id}:#{content}") |> Base.encode16(case: :lower)
        "hash:#{hash}"
    end
  end

  defp redact_map(nil), do: %{}

  defp redact_map(map) when is_map(map) do
    Map.new(map, fn {k, v} ->
      cond do
        sensitive_key?(k) -> {k, "[REDACTED]"}
        true -> {k, redact_value(v)}
      end
    end)
  end

  defp redact_map(other), do: other

  defp redact_value(v) when is_map(v), do: redact_map(v)
  defp redact_value(v) when is_list(v), do: Enum.map(v, &redact_value/1)
  defp redact_value(v) when is_binary(v), do: redact_string(v)
  defp redact_value(v), do: v

  defp redact_string(str) do
    Regex.replace(@bearer_re, str, "Bearer [REDACTED]")
  end

  defp sensitive_key?(key) when is_binary(key) do
    downcased = String.downcase(key)
    Enum.any?(@sensitive_keys, &String.contains?(downcased, &1))
  end

  defp sensitive_key?(key) when is_atom(key), do: sensitive_key?(Atom.to_string(key))
  defp sensitive_key?(_), do: false
end
