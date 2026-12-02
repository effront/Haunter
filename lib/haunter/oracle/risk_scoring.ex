defmodule Haunter.Oracle.RiskScoring do
  @moduledoc false

  @weights %{severity: 0.45, confidence: 0.25, asset_criticality: 0.20, exposure: 0.10}
  @formula_version "1.0.0"

  def priority_index(input) do
    s = clamp(Map.get(input, :severity, 0.5))
    c = clamp(Map.get(input, :confidence, 0.5))
    a = clamp(Map.get(input, :asset_criticality, 0.5))
    e = clamp(Map.get(input, :exposure, 0.5))

    100 *
      (@weights.severity * s + @weights.confidence * c + @weights.asset_criticality * a +
         @weights.exposure * e)
  end

  def priority_index_with_meta(input) do
    required = [:severity]
    missing_required = Enum.filter(required, &(not Map.has_key?(input, &1)))

    if missing_required != [] do
      {:error, :missing_required_factor}
    else
      optional = [:confidence, :asset_criticality, :exposure]
      missing = Enum.filter(optional, &(not Map.has_key?(input, &1)))

      score = priority_index(input)

      metadata = %{
        formula_version: @formula_version,
        uncertainty: missing != [],
        missing_factors: missing,
        weights: @weights
      }

      {score, metadata}
    end
  end

  def classify(score) when is_number(score) do
    cond do
      score >= 75 -> :urgent
      score >= 50 -> :high
      score >= 25 -> :medium
      true -> :low
    end
  end

  def build_context(finding) do
    %{
      source_cvss: Map.get(finding, :source_cvss),
      source_cvss_vector: Map.get(finding, :source_cvss_vector),
      detection_severity: Map.get(finding, :detection_severity),
      confidence: Map.get(finding, :confidence)
    }
  end

  defp clamp(v) when is_number(v), do: max(0.0, min(1.0, v / 1.0))
  defp clamp(_), do: 0.5
end
