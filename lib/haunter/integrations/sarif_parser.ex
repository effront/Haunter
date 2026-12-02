defmodule Haunter.Integrations.SarifParser do
  @moduledoc false

  @sarif_version "2.1.0"

  defmodule ParsedFinding do
    @moduledoc false
    defstruct [
      :module,
      :endpoint,
      :title,
      :severity,
      :evidence,
      :impact,
      :reproduction,
      :recommendation,
      :cwe_id,
      :cwe_title,
      :cvss_vector,
      :cvss_score,
      :tool_name,
      :tool_version
    ]
  end

  @spec parse(map()) :: {:ok, list(ParsedFinding.t())} | {:error, term()}
  def parse(%{"version" => @sarif_version, "runs" => runs}) when is_list(runs) do
    findings =
      Enum.flat_map(runs, fn run ->
        parse_run(run)
      end)

    {:ok, findings}
  end

  def parse(%{"version" => version}) do
    {:error, {:unsupported_sarif_version, version}}
  end

  def parse(_), do: {:error, :invalid_sarif}

  defp parse_run(%{"tool" => tool, "results" => results}) when is_list(results) do
    tool_name = get_in(tool, ["driver", "name"])
    tool_version = get_in(tool, ["driver", "version"])
    rules = build_rule_index(get_in(tool, ["driver", "rules"]) || [])

    Enum.map(results, fn result ->
      parse_result(result, rules, tool_name, tool_version)
    end)
  end

  defp parse_run(_), do: []

  defp parse_result(result, rules, tool_name, tool_version) do
    rule_id = Map.get(result, "ruleId")
    rule = Map.get(rules, rule_id, %{})
    props = Map.get(result, "properties", %{})
    rule_props = Map.get(rule, "properties", %{})

    endpoint = extract_endpoint(result)

    %ParsedFinding{
      module: rule_id,
      endpoint: endpoint,
      title: get_in(result, ["message", "text"]),
      severity: Map.get(props, "severity") |> normalize_severity(),
      evidence: Map.get(props, "evidence"),
      impact: Map.get(props, "impact"),
      reproduction: Map.get(props, "reproduction"),
      recommendation: Map.get(props, "recommendation"),
      cwe_id: Map.get(rule_props, "cweId") || Map.get(props, "cweId"),
      cwe_title: Map.get(rule_props, "cweTitle") || Map.get(props, "cweTitle"),
      cvss_vector: Map.get(rule_props, "cvssVector") || Map.get(props, "cvssVector"),
      cvss_score:
        normalize_score(Map.get(rule_props, "cvssScore") || Map.get(props, "cvssScore")),
      tool_name: tool_name,
      tool_version: tool_version
    }
  end

  defp build_rule_index(rules) do
    Map.new(rules, fn rule -> {Map.get(rule, "id"), rule} end)
  end

  defp extract_endpoint(result) do
    result
    |> Map.get("locations", [])
    |> List.first(%{})
    |> get_in(["physicalLocation", "artifactLocation", "uri"])
  end

  @valid_severities ~w(critical high medium low info)

  defp normalize_severity(nil), do: nil

  defp normalize_severity(severity) when is_binary(severity) do
    downcased = String.downcase(severity)
    if downcased in @valid_severities, do: downcased, else: nil
  end

  defp normalize_score(nil), do: nil
  defp normalize_score(score) when is_float(score), do: score
  defp normalize_score(score) when is_integer(score), do: score / 1
  defp normalize_score(_), do: nil

  @spec sarif?(map()) :: boolean()
  def sarif?(%{"version" => _, "runs" => _}), do: true
  def sarif?(%{"$schema" => schema}) when is_binary(schema), do: String.contains?(schema, "sarif")
  def sarif?(_), do: false
end
