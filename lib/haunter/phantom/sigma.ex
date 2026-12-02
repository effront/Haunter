defmodule Haunter.Phantom.Sigma do
  @level_map %{
    "critical" => "critical",
    "high" => "high",
    "medium" => "medium",
    "low" => "low",
    "informational" => "info"
  }

  def translate(sigma) when is_map(sigma) do
    with {:ok, detection} <- extract_detection(sigma),
         {:ok, condition} <- extract_condition(sigma),
         {:ok, match} <- translate_condition(detection, condition) do
      definition = %{
        "id" => sigma["id"] || "sigma.#{UUID.uuid4()}",
        "version" => 1,
        "name" => sigma["title"] || "Untitled Sigma Rule",
        "severity" => translate_level(sigma["level"]),
        "status" => sigma["status"] || "experimental",
        "match" => match,
        "metadata" => build_metadata(sigma)
      }

      {:ok, definition}
    end
  end

  def translate(_), do: {:error, :invalid_sigma_rule}

  def translate_file(path) do
    case YamlElixir.read_from_file(path) do
      {:ok, sigma} -> translate(sigma)
      {:error, reason} -> {:error, {:yaml_parse_error, reason}}
    end
  end

  defp extract_detection(%{"detection" => detection}) when is_map(detection), do: {:ok, detection}
  defp extract_detection(_), do: {:error, %{field: :detection}}

  defp extract_condition(%{"detection" => %{"condition" => cond}}) when is_binary(cond) do
    {:ok, String.trim(cond)}
  end

  defp extract_condition(_), do: {:error, :missing_condition}

  defp translate_condition(detection, "selection") do
    translate_selection(detection["selection"])
  end

  defp translate_condition(detection, "selection and not filter") do
    with {:ok, sel} <- translate_selection(detection["selection"]),
         {:ok, flt} <- translate_selection(detection["filter"]) do
      {:ok, %{"all" => [sel, %{"not" => flt}]}}
    end
  end

  defp translate_condition(detection, "selection or filter") do
    with {:ok, sel} <- translate_selection(detection["selection"]),
         {:ok, flt} <- translate_selection(detection["filter"]) do
      {:ok, %{"any" => [sel, flt]}}
    end
  end

  defp translate_condition(_detection, condition) do
    {:error, %{unsupported: [{:condition_syntax, condition}]}}
  end

  defp translate_selection(selection) when is_map(selection) do
    predicates =
      Enum.map(selection, fn {field, value} ->
        {mapped_field, op, mapped_value} = map_field_value(field, value)
        %{"field" => mapped_field, "op" => op, "value" => mapped_value}
      end)

    {:ok, %{"all" => predicates}}
  end

  defp translate_selection(selection) when is_list(selection) do
    results = Enum.map(selection, &translate_selection/1)
    errors = for {:error, e} <- results, do: e

    if errors == [] do
      compiled = for {:ok, p} <- results, do: p
      {:ok, %{"any" => compiled}}
    else
      {:error, {:unsupported, :list_selection, errors}}
    end
  end

  defp translate_selection(_), do: {:error, :invalid_selection}

  defp map_field_value(field, value) when is_list(value) do
    {field, "in", value}
  end

  defp map_field_value(field, value) when is_binary(value) do
    cond do
      String.contains?(value, "*") ->
        regex = value |> Regex.escape() |> String.replace("\\*", ".*")
        {field, "regex", "^#{regex}$"}

      true ->
        {field, "eq", value}
    end
  end

  defp map_field_value(field, value) do
    {field, "eq", value}
  end

  defp translate_level(level) when is_binary(level) do
    Map.get(@level_map, String.downcase(level), "medium")
  end

  defp translate_level(_), do: "medium"

  defp build_metadata(sigma) do
    metadata = %{}

    metadata =
      case sigma["tags"] do
        tags when is_list(tags) ->
          techniques =
            tags
            |> Enum.filter(&String.starts_with?(&1, "attack.t"))
            |> Enum.map(&String.trim_leading(&1, "attack."))
            |> Enum.map(&String.upcase/1)

          if techniques != [] do
            Map.put(metadata, "attack_techniques", techniques)
          else
            metadata
          end

        _ ->
          metadata
      end

    metadata =
      if sigma["description"] do
        Map.put(metadata, "description", sigma["description"])
      else
        metadata
      end

    metadata =
      if sigma["references"] do
        Map.put(metadata, "references", sigma["references"])
      else
        metadata
      end

    metadata
  end
end
