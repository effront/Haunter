defmodule Haunter.Specter.Validator do
  @supported_versions [1]
  @max_event_size 1_048_576
  @max_attributes_keys 1_000
  @max_future_seconds 7 * 86_400

  def validate(event) when is_map(event) do
    errors =
      []
      |> check_schema_version(event)
      |> check_required_string(event, :event_id)
      |> check_required_string(event, :event_type)
      |> check_required_string(event, :source_id)
      |> check_occurred_at(event)
      |> check_attributes(event)
      |> check_size(event)

    case errors do
      [] -> :ok
      errs -> {:error, Enum.reverse(errs)}
    end
  end

  def validate(_), do: {:error, [not_a_map: "expected a map"]}

  defp check_schema_version(errors, event) do
    case Map.get(event, :schema_version) do
      nil -> [{:schema_version, "is required"} | errors]
      v when v in @supported_versions -> errors
      _ -> [{:schema_version, "unsupported version"} | errors]
    end
  end

  defp check_required_string(errors, event, field) do
    case Map.get(event, field) do
      v when is_binary(v) and v != "" -> errors
      nil -> [{field, "is required"} | errors]
      "" -> [{field, "must not be empty"} | errors]
      _ -> [{field, "must be a string"} | errors]
    end
  end

  defp check_occurred_at(errors, event) do
    case Map.get(event, :occurred_at) do
      nil -> [{:occurred_at, "is required"} | errors]
      %DateTime{} = dt -> check_future(errors, dt)
      _ -> [{:occurred_at, "must be a DateTime"} | errors]
    end
  end

  defp check_future(errors, dt) do
    max = DateTime.add(DateTime.utc_now(), @max_future_seconds, :second)

    if DateTime.compare(dt, max) == :gt do
      [{:occurred_at, "is too far in the future"} | errors]
    else
      errors
    end
  end

  defp check_attributes(errors, event) do
    case Map.get(event, :attributes) do
      nil ->
        errors

      attrs when is_map(attrs) and map_size(attrs) > @max_attributes_keys ->
        [{:attributes, "too many keys"} | errors]

      _ ->
        errors
    end
  end

  defp check_size(errors, event) do
    size = event |> Jason.encode!() |> byte_size()

    if size > @max_event_size do
      [{:size, "exceeds maximum #{@max_event_size} bytes"} | errors]
    else
      errors
    end
  end
end
