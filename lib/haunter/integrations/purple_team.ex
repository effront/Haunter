defmodule Haunter.Integrations.PurpleTeam do
  @moduledoc false

  defmodule TestCase do
    @moduledoc false
    defstruct [
      :id,
      :category,
      :technique,
      :description,
      :asset_id,
      :finding_ref,
      :expected_event_types,
      :expected_rule_ids
    ]
  end

  defmodule Manifest do
    @moduledoc false
    defstruct [
      :assessment_id,
      :title,
      :scope,
      :tools,
      :test_cases
    ]
  end

  defmodule Classification do
    @moduledoc false
    defstruct [
      :test_case_id,
      :status,
      :matching_events,
      :matching_alerts,
      :observations,
      :reason
    ]

    @type status :: :detected | :observed_not_detected | :unobserved | :unknown
  end

  defmodule CoverageReport do
    @moduledoc false
    defstruct [
      :assessment_id,
      :title,
      :time_window,
      :summary,
      :categories,
      :classifications,
      :generated_at
    ]
  end

  @spec parse_manifest(map()) :: {:ok, Manifest.t()} | {:error, term()}
  def parse_manifest(%{"assessment_id" => id, "test_cases" => cases} = raw)
      when is_binary(id) and is_list(cases) do
    parsed_cases =
      Enum.map(cases, fn tc ->
        %TestCase{
          id: Map.get(tc, "id"),
          category: Map.get(tc, "category"),
          technique: Map.get(tc, "technique"),
          description: Map.get(tc, "description"),
          asset_id: Map.get(tc, "asset_id"),
          finding_ref: Map.get(tc, "finding_ref"),
          expected_event_types: Map.get(tc, "expected_event_types", []),
          expected_rule_ids: Map.get(tc, "expected_rule_ids", [])
        }
      end)

    manifest = %Manifest{
      assessment_id: id,
      title: Map.get(raw, "title"),
      scope: Map.get(raw, "scope"),
      tools: Map.get(raw, "tools"),
      test_cases: parsed_cases
    }

    {:ok, manifest}
  end

  def parse_manifest(_), do: {:error, :invalid_manifest}

  @spec classify_test_case(TestCase.t(), list(), list(), list()) :: Classification.t()
  def classify_test_case(%TestCase{} = tc, events, alerts, observations) do
    matching_events = find_matching_events(tc, events)
    matching_alerts = find_matching_alerts(tc, alerts)
    has_observations = has_relevant_observations?(tc, observations)

    {status, reason} =
      cond do
        # No expected detections for this test case (e.g., passive TLS scan)
        tc.expected_event_types == [] and tc.expected_rule_ids == [] ->
          {:unknown, "no expected detections defined for this test case"}

        # Matching alerts found - confirmed detection
        matching_alerts != [] ->
          {:detected, "#{length(matching_alerts)} matching alert(s) from expected rules"}

        # Events seen but no alert fired
        matching_events != [] ->
          {:observed_not_detected,
           "#{length(matching_events)} matching event(s) but no detection rule fired"}

        # No events at all but asset was observable
        has_observations ->
          {:unobserved, "asset was reachable but no matching events in time window"}

        # Insufficient telemetry
        true ->
          {:unknown, "insufficient telemetry to determine detection status"}
      end

    %Classification{
      test_case_id: tc.id,
      status: status,
      matching_events: matching_events,
      matching_alerts: matching_alerts,
      observations: if(has_observations, do: :present, else: :absent),
      reason: reason
    }
  end

  @spec run_coverage_assessment(Manifest.t(), list(), list(), list()) :: CoverageReport.t()
  def run_coverage_assessment(%Manifest{} = manifest, events, alerts, observations) do
    classifications =
      Enum.map(manifest.test_cases, fn tc ->
        classify_test_case(tc, events, alerts, observations)
      end)

    summary = compute_summary(classifications)
    categories = compute_category_breakdown(manifest.test_cases, classifications)

    %CoverageReport{
      assessment_id: manifest.assessment_id,
      title: manifest.title,
      time_window: get_in(manifest.scope, ["time_window"]) || %{},
      summary: summary,
      categories: categories,
      classifications: classifications,
      generated_at: DateTime.utc_now()
    }
  end

  @spec generate_report(CoverageReport.t()) :: map()
  def generate_report(%CoverageReport{} = report) do
    %{
      schema_version: 1,
      assessment_id: report.assessment_id,
      title: report.title,
      time_window: report.time_window,
      generated_at: DateTime.to_iso8601(report.generated_at),
      summary: report.summary,
      categories: report.categories,
      test_cases:
        Enum.map(report.classifications, fn c ->
          %{
            test_case_id: c.test_case_id,
            status: c.status,
            matching_events: length(c.matching_events || []),
            matching_alerts: length(c.matching_alerts || []),
            observations: c.observations,
            reason: c.reason
          }
        end)
    }
  end

  # -- Private -----------------------------------------------------------------

  defp find_matching_events(%TestCase{asset_id: asset_id, expected_event_types: types}, events) do
    Enum.filter(events, fn event ->
      event_asset = Map.get(event, :asset_id) || Map.get(event, "asset_id")
      event_type = Map.get(event, :event_type) || Map.get(event, "event_type")

      event_asset == asset_id and event_type in types
    end)
  end

  defp find_matching_alerts(%TestCase{asset_id: asset_id, expected_rule_ids: rule_ids}, alerts) do
    Enum.filter(alerts, fn alert ->
      alert_asset = Map.get(alert, :asset_id) || Map.get(alert, "asset_id")
      alert_rule = Map.get(alert, :rule_id) || Map.get(alert, "rule_id")

      alert_asset == asset_id and alert_rule in rule_ids
    end)
  end

  defp has_relevant_observations?(%TestCase{asset_id: asset_id}, observations) do
    Enum.any?(observations, fn obs ->
      obs_asset = Map.get(obs, :asset_id) || Map.get(obs, "asset_id")
      obs_asset == asset_id
    end)
  end

  defp compute_summary(classifications) do
    counts =
      Enum.reduce(
        classifications,
        %{detected: 0, observed_not_detected: 0, unobserved: 0, unknown: 0},
        fn %{status: status}, acc ->
          Map.update!(acc, status, &(&1 + 1))
        end
      )

    evaluable = counts.detected + counts.observed_not_detected + counts.unobserved

    detection_rate =
      if evaluable > 0 do
        Float.round(counts.detected / evaluable * 100, 1)
      else
        0.0
      end

    Map.merge(counts, %{
      total: length(classifications),
      evaluable: evaluable,
      detection_rate: detection_rate
    })
  end

  defp compute_category_breakdown(test_cases, classifications) do
    class_by_id = Map.new(classifications, fn c -> {c.test_case_id, c} end)

    test_cases
    |> Enum.group_by(& &1.category)
    |> Enum.map(fn {category, cases} ->
      statuses =
        Enum.map(cases, fn tc ->
          case Map.get(class_by_id, tc.id) do
            nil -> :unknown
            c -> c.status
          end
        end)

      detected = Enum.count(statuses, &(&1 == :detected))
      evaluable = Enum.count(statuses, &(&1 in [:detected, :observed_not_detected, :unobserved]))

      rate =
        if evaluable > 0 do
          Float.round(detected / evaluable * 100, 1)
        else
          0.0
        end

      %{
        category: category,
        total: length(cases),
        detected: detected,
        evaluable: evaluable,
        detection_rate: rate
      }
    end)
    |> Enum.sort_by(& &1.category)
  end
end
