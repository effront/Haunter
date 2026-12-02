defmodule Haunter.Integrations.PurpleTeamTest do
  use ExUnit.Case, async: true

  alias Haunter.Integrations.PurpleTeam
  alias Haunter.Integrations.PurpleTeam.{TestCase, Manifest, Classification, CoverageReport}

  @fixtures_dir Path.expand("../../fixtures", __DIR__)

  describe "parse_manifest/1" do
    test "parses valid manifest" do
      manifest_data = %{
        "assessment_id" => "pt-2026-001",
        "title" => "Q4 Exercise",
        "scope" => %{"target" => "https://example.com"},
        "tools" => %{"offensive" => %{"name" => "AnarCry", "version" => "2.5.0"}},
        "test_cases" => [
          %{
            "id" => "tc-001",
            "category" => "injection",
            "technique" => "T1190",
            "description" => "SQL injection test",
            "asset_id" => "asset-web-01",
            "expected_event_types" => ["web.attack.sqli"],
            "expected_rule_ids" => ["haunter.web.sqli-attempt"]
          },
          %{
            "id" => "tc-002",
            "category" => "authentication",
            "asset_id" => "asset-web-01",
            "expected_event_types" => [],
            "expected_rule_ids" => []
          }
        ]
      }

      assert {:ok, %Manifest{} = m} = PurpleTeam.parse_manifest(manifest_data)
      assert m.assessment_id == "pt-2026-001"
      assert length(m.test_cases) == 2
      assert hd(m.test_cases).id == "tc-001"
      assert hd(m.test_cases).category == "injection"
    end

    test "rejects manifest without assessment_id" do
      assert {:error, :invalid_manifest} = PurpleTeam.parse_manifest(%{"test_cases" => []})
    end

    test "rejects manifest without test_cases" do
      assert {:error, :invalid_manifest} =
               PurpleTeam.parse_manifest(%{"assessment_id" => "pt-001"})
    end

    test "rejects non-map input" do
      assert {:error, :invalid_manifest} = PurpleTeam.parse_manifest("string")
    end
  end

  describe "classify_test_case/4" do
    setup do
      tc = %TestCase{
        id: "tc-001",
        category: "injection",
        technique: "T1190",
        description: "SQL injection",
        asset_id: "asset-web-01",
        expected_event_types: ["web.attack.sqli", "ids.alert"],
        expected_rule_ids: ["haunter.web.sqli-attempt"]
      }

      %{tc: tc}
    end

    test "classifies as :detected when matching alerts exist", %{tc: tc} do
      events = [%{asset_id: "asset-web-01", event_type: "web.attack.sqli"}]
      alerts = [%{asset_id: "asset-web-01", rule_id: "haunter.web.sqli-attempt"}]
      observations = [%{asset_id: "asset-web-01"}]

      result = PurpleTeam.classify_test_case(tc, events, alerts, observations)
      assert %Classification{} = result
      assert result.status == :detected
      assert result.test_case_id == "tc-001"
      assert length(result.matching_alerts) == 1
    end

    test "classifies as :observed_not_detected when events but no alerts", %{tc: tc} do
      events = [%{asset_id: "asset-web-01", event_type: "web.attack.sqli"}]
      alerts = []
      observations = [%{asset_id: "asset-web-01"}]

      result = PurpleTeam.classify_test_case(tc, events, alerts, observations)
      assert result.status == :observed_not_detected
      assert length(result.matching_events) == 1
    end

    test "classifies as :unobserved when asset reachable but no events", %{tc: tc} do
      events = []
      alerts = []
      observations = [%{asset_id: "asset-web-01"}]

      result = PurpleTeam.classify_test_case(tc, events, alerts, observations)
      assert result.status == :unobserved
    end

    test "classifies as :unknown when insufficient telemetry", %{tc: tc} do
      events = []
      alerts = []
      observations = []

      result = PurpleTeam.classify_test_case(tc, events, alerts, observations)
      assert result.status == :unknown
      assert String.contains?(result.reason, "insufficient telemetry")
    end

    test "classifies as :unknown when no expected detections defined" do
      tc = %TestCase{
        id: "tc-passive",
        category: "discovery",
        asset_id: "asset-web-01",
        expected_event_types: [],
        expected_rule_ids: []
      }

      result = PurpleTeam.classify_test_case(tc, [], [], [%{asset_id: "asset-web-01"}])
      assert result.status == :unknown
      assert String.contains?(result.reason, "no expected detections")
    end

    test "does not match events for wrong asset", %{tc: tc} do
      events = [%{asset_id: "asset-web-02", event_type: "web.attack.sqli"}]
      alerts = [%{asset_id: "asset-web-02", rule_id: "haunter.web.sqli-attempt"}]
      observations = [%{asset_id: "asset-web-01"}]

      result = PurpleTeam.classify_test_case(tc, events, alerts, observations)
      assert result.status == :unobserved
    end

    test "does not match events of wrong type", %{tc: tc} do
      events = [%{asset_id: "asset-web-01", event_type: "auth.failure"}]
      alerts = []
      observations = [%{asset_id: "asset-web-01"}]

      result = PurpleTeam.classify_test_case(tc, events, alerts, observations)
      assert result.status == :unobserved
    end

    test "handles string-keyed maps in events/alerts" do
      tc = %TestCase{
        id: "tc-str",
        category: "test",
        asset_id: "asset-01",
        expected_event_types: ["web.attack"],
        expected_rule_ids: ["rule.test"]
      }

      events = [%{"asset_id" => "asset-01", "event_type" => "web.attack"}]
      alerts = [%{"asset_id" => "asset-01", "rule_id" => "rule.test"}]
      observations = [%{"asset_id" => "asset-01"}]

      result = PurpleTeam.classify_test_case(tc, events, alerts, observations)
      assert result.status == :detected
    end
  end

  describe "run_coverage_assessment/4" do
    test "computes full coverage report" do
      manifest = %Manifest{
        assessment_id: "pt-test",
        title: "Test Exercise",
        scope: %{
          "time_window" => %{"start" => "2026-01-01T00:00:00Z", "end" => "2026-01-01T23:59:59Z"}
        },
        tools: nil,
        test_cases: [
          %TestCase{
            id: "tc-001",
            category: "injection",
            asset_id: "asset-01",
            expected_event_types: ["web.attack.sqli"],
            expected_rule_ids: ["rule.sqli"]
          },
          %TestCase{
            id: "tc-002",
            category: "injection",
            asset_id: "asset-01",
            expected_event_types: ["web.attack.xss"],
            expected_rule_ids: ["rule.xss"]
          },
          %TestCase{
            id: "tc-003",
            category: "authentication",
            asset_id: "asset-01",
            expected_event_types: ["auth.brute"],
            expected_rule_ids: ["rule.brute"]
          }
        ]
      }

      events = [
        %{asset_id: "asset-01", event_type: "web.attack.sqli"},
        %{asset_id: "asset-01", event_type: "web.attack.xss"}
      ]

      alerts = [
        %{asset_id: "asset-01", rule_id: "rule.sqli"}
      ]

      observations = [%{asset_id: "asset-01"}]

      report = PurpleTeam.run_coverage_assessment(manifest, events, alerts, observations)
      assert %CoverageReport{} = report
      assert report.assessment_id == "pt-test"
      assert report.summary.total == 3
      assert report.summary.detected == 1
      assert report.summary.observed_not_detected == 1
      assert report.summary.unobserved == 1
      assert report.summary.evaluable == 3
      assert_in_delta report.summary.detection_rate, 33.3, 0.1

      assert length(report.categories) == 2

      injection_cat = Enum.find(report.categories, &(&1.category == "injection"))
      assert injection_cat.detected == 1
      assert injection_cat.evaluable == 2
      assert_in_delta injection_cat.detection_rate, 50.0, 0.1
    end

    test "handles empty test cases" do
      manifest = %Manifest{
        assessment_id: "empty",
        title: "Empty",
        scope: %{},
        tools: nil,
        test_cases: []
      }

      report = PurpleTeam.run_coverage_assessment(manifest, [], [], [])
      assert report.summary.total == 0
      assert report.summary.detection_rate == 0.0
    end

    test "100% detection rate when all detected" do
      manifest = %Manifest{
        assessment_id: "perfect",
        title: "Perfect",
        scope: %{},
        tools: nil,
        test_cases: [
          %TestCase{
            id: "tc-1",
            category: "test",
            asset_id: "a",
            expected_event_types: ["e"],
            expected_rule_ids: ["r"]
          }
        ]
      }

      events = [%{asset_id: "a", event_type: "e"}]
      alerts = [%{asset_id: "a", rule_id: "r"}]

      report = PurpleTeam.run_coverage_assessment(manifest, events, alerts, [%{asset_id: "a"}])
      assert report.summary.detection_rate == 100.0
    end
  end

  describe "generate_report/1" do
    test "generates serializable report map" do
      report = %CoverageReport{
        assessment_id: "pt-001",
        title: "Test",
        time_window: %{"start" => "2026-01-01T00:00:00Z"},
        summary: %{
          total: 2,
          detected: 1,
          evaluable: 2,
          detection_rate: 50.0,
          observed_not_detected: 1,
          unobserved: 0,
          unknown: 0
        },
        categories: [
          %{category: "test", total: 2, detected: 1, evaluable: 2, detection_rate: 50.0}
        ],
        classifications: [
          %Classification{
            test_case_id: "tc-1",
            status: :detected,
            matching_events: [%{}],
            matching_alerts: [%{}],
            observations: :present,
            reason: "1 alert"
          },
          %Classification{
            test_case_id: "tc-2",
            status: :observed_not_detected,
            matching_events: [%{}],
            matching_alerts: [],
            observations: :present,
            reason: "no alert"
          }
        ],
        generated_at: ~U[2026-12-01 00:00:00Z]
      }

      output = PurpleTeam.generate_report(report)
      assert output.schema_version == 1
      assert output.assessment_id == "pt-001"
      assert output.summary.detection_rate == 50.0
      assert length(output.test_cases) == 2
      assert hd(output.test_cases).status == :detected
      assert hd(output.test_cases).matching_alerts == 1
    end
  end

  describe "parse fixture file" do
    test "parses the purple team manifest fixture" do
      path = Path.join(@fixtures_dir, "purple_team_manifest.json")

      if File.exists?(path) do
        {:ok, content} = File.read(path)
        {:ok, data} = Jason.decode(content)
        assert {:ok, %Manifest{}} = PurpleTeam.parse_manifest(data)
      end
    end
  end
end
