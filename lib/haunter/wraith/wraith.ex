defmodule Haunter.Wraith do
  @ip_fields [
    [:network, :source_ip],
    [:network, :dest_ip],
    ["network", "source_ip"],
    ["network", "dest_ip"]
  ]
  @domain_fields [[:network, :domain], ["network", "domain"]]
  @hash_fields [[:attributes, :file_hash], ["attributes", "file_hash"]]

  def match_indicators(event) when is_map(event) do
    indicators = get_active_indicators()

    ip_matches = match_by_type(event, indicators, "ip", @ip_fields)
    domain_matches = match_by_type(event, indicators, "domain", @domain_fields)
    hash_matches = match_by_type(event, indicators, "hash", @hash_fields)

    ip_matches ++ domain_matches ++ hash_matches
  end

  def match_indicators(_), do: []

  def lookup_indicator(indicator_value, _tenant_id) do
    import Ecto.Query

    now = DateTime.utc_now()
    normalized = normalize_value(indicator_value)

    results =
      Haunter.Repo.all(
        from(i in Haunter.Wraith.Indicator,
          where: fragment("LOWER(?) = ?", i.value, ^normalized),
          where: is_nil(i.expires_at) or i.expires_at > ^now
        )
      )

    {:ok, results}
  rescue
    e -> {:error, Exception.message(e)}
  end

  defp match_by_type(event, indicators, type, field_paths) do
    type_indicators = Enum.filter(indicators, &(&1.type == type))

    if type_indicators == [] do
      []
    else
      values = extract_values(event, field_paths)
      indicator_values = Map.new(type_indicators, &{normalize_value(&1.value), &1})

      for value <- values,
          normalized = normalize_value(value),
          indicator = Map.get(indicator_values, normalized),
          indicator != nil do
        %{
          indicator_id: indicator.id,
          indicator_type: indicator.type,
          indicator_value: indicator.value,
          matched_field_value: value,
          source: indicator.source,
          confidence: indicator.confidence
        }
      end
    end
  end

  defp extract_values(event, field_paths) do
    field_paths
    |> Enum.map(&get_nested(event, &1))
    |> Enum.reject(&is_nil/1)
    |> Enum.uniq()
  end

  defp get_nested(map, []) when is_map(map), do: nil

  defp get_nested(map, [key]) when is_map(map) do
    Map.get(map, key)
  end

  defp get_nested(map, [key | rest]) when is_map(map) do
    case Map.get(map, key) do
      nested when is_map(nested) -> get_nested(nested, rest)
      _ -> nil
    end
  end

  defp get_nested(_, _), do: nil

  defp normalize_value(value) when is_binary(value), do: String.downcase(String.trim(value))
  defp normalize_value(value), do: value

  defp get_active_indicators do
    import Ecto.Query

    try do
      now = DateTime.utc_now()

      Haunter.Repo.all(
        from(i in Haunter.Wraith.Indicator,
          where: is_nil(i.expires_at) or i.expires_at > ^now,
          select: %{
            id: i.id,
            type: i.type,
            value: i.value,
            source: i.source,
            confidence: i.confidence
          }
        )
      )
    rescue
      _ -> []
    end
  end
end
