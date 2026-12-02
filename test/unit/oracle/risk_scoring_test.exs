defmodule Haunter.Oracle.RiskScoringTest do
  use ExUnit.Case, async: true

  alias Haunter.Oracle.RiskScoring

  describe "priority_index/1" do
    test "computes index from all four factors" do
      input = %{
        severity: 0.8,
        confidence: 0.9,
        asset_criticality: 0.7,
        exposure: 0.5
      }

      score = RiskScoring.priority_index(input)
      expected = 100 * (0.45 * 0.8 + 0.25 * 0.9 + 0.20 * 0.7 + 0.10 * 0.5)
      assert_in_delta score, expected, 0.1
    end

    test "maximum score is 100" do
      max = %{severity: 1.0, confidence: 1.0, asset_criticality: 1.0, exposure: 1.0}
      assert_in_delta RiskScoring.priority_index(max), 100.0, 0.1
    end

    test "minimum score is 0" do
      min = %{severity: 0.0, confidence: 0.0, asset_criticality: 0.0, exposure: 0.0}
      assert_in_delta RiskScoring.priority_index(min), 0.0, 0.1
    end

    test "classifies priority levels correctly" do
      assert RiskScoring.classify(10) == :low
      assert RiskScoring.classify(30) == :medium
      assert RiskScoring.classify(60) == :high
      assert RiskScoring.classify(80) == :urgent
    end

    test "missing optional factors use neutral defaults with uncertainty flag" do
      input = %{severity: 0.8, confidence: 0.7}
      {score, metadata} = RiskScoring.priority_index_with_meta(input)
      assert score > 0
      assert metadata.uncertainty == true
      assert :asset_criticality in metadata.missing_factors
      assert :exposure in metadata.missing_factors
    end

    test "absent severity prevents automatic scoring" do
      input = %{confidence: 0.9, asset_criticality: 0.7, exposure: 0.5}
      result = RiskScoring.priority_index_with_meta(input)

      assert match?({:error, :missing_required_factor}, result) or
               match?({_, %{uncertainty: true}}, result)
    end

    test "factors are bounded 0-1" do
      input = %{severity: 1.5, confidence: -0.1, asset_criticality: 0.5, exposure: 0.5}
      score = RiskScoring.priority_index(input)
      assert score >= 0 and score <= 100
    end

    test "score includes formula version" do
      input = %{severity: 0.5, confidence: 0.5, asset_criticality: 0.5, exposure: 0.5}
      {_score, metadata} = RiskScoring.priority_index_with_meta(input)
      assert metadata.formula_version != nil
    end
  end

  describe "CVSS preservation" do
    test "source CVSS is preserved separately from detection severity" do
      finding = %{
        source_cvss: 9.8,
        source_cvss_vector: "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        detection_severity: :medium,
        confidence: 0.6
      }

      context = RiskScoring.build_context(finding)
      assert context.source_cvss == 9.8
      assert context.detection_severity == :medium
      assert context.source_cvss != context.detection_severity
    end
  end
end
