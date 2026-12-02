defmodule Haunter.Integration.EndToEndTest do
  use Haunter.DataCase

  @moduletag :integration

  describe "full workflow: discover -> assess -> detect -> analyze -> report" do
    test "end-to-end: OhmZ import -> AnarCry import -> ingest events -> detect -> incidents -> coverage" do
      tenant = "test-tenant"

      # Step 1: Import OhmZ scan results -> assets created
      ohmz_records = ohmz_scan_json()

      {:ok, ohmz_result} =
        Haunter.Integrations.OhmzAdapter.import(ohmz_records, tenant_id: tenant)

      assert ohmz_result.assets_created >= 2, "Should create at least 2 assets from OhmZ scan"

      # Step 2: Import AnarCry findings -> findings linked to assets
      anarcry_findings = anarcry_findings_json()

      {:ok, anarcry_result} =
        Haunter.Integrations.AnarcryAdapter.import(anarcry_findings, tenant_id: tenant)

      assert anarcry_result.findings_created == 5, "Should import all 5 findings"
      assert anarcry_result.assets_linked >= 1, "Should link findings to assets"

      # Step 3: Ingest security events -> events normalized
      events = events_ndjson()

      rules = [
        build(:rule,
          id: "haunter.auth.failure-threshold",
          match: %{
            "all" => [
              %{"field" => "event_type", "op" => "eq", "value" => "authentication.failure"}
            ]
          }
        ),
        build(:rule,
          id: "haunter.web.sqli-attempt",
          match: %{
            "all" => [%{"field" => "event_type", "op" => "eq", "value" => "web.attack.sqli"}]
          }
        ),
        build(:rule,
          id: "haunter.recon.port-scan",
          match: %{
            "all" => [
              %{"field" => "event_type", "op" => "eq", "value" => "network.scan"},
              %{"field" => "attributes.ports_scanned", "op" => "gte", "value" => 100}
            ]
          }
        )
      ]

      {:ok, pipeline_result} = Haunter.Pipeline.process_batch(events, rules)
      assert pipeline_result.events_accepted == length(events), "All events should be accepted"

      assert pipeline_result.alerts_generated >= 2,
             "Should generate alerts for auth failures and SQLi"

      # Step 4: Alerts should be groupable into incidents
      {:ok, alerts} = Haunter.Eclipse.list_alerts(tenant_id: tenant, status: "new")
      assert length(alerts) >= 2

      # Step 5: Create incident from related alerts
      auth_alerts = Enum.filter(alerts, &(&1.rule_id == "haunter.auth.failure-threshold"))

      incident_attrs =
        build(:incident,
          title: "Brute force followed by suspicious activity",
          alert_ids: Enum.map(auth_alerts, & &1.alert_id),
          tenant_id: tenant
        )

      {:ok, incident, _audit} = Haunter.Eclipse.create_incident(incident_attrs)
      assert incident.status == "new"

      # Step 6: Acknowledge incident
      {:ok, acked, audit} =
        Haunter.Eclipse.transition_incident(incident, "investigating", "analyst-01")

      assert acked.status == "investigating"
      assert audit.actor == "analyst-01"

      # Step 7: Run Purple Team coverage
      manifest = purple_team_manifest()
      {:ok, coverage} = Haunter.Integrations.PurpleTeam.run(manifest, tenant_id: tenant)
      assert coverage.total == 5
      assert coverage.detected >= 1, "At least SQLi should be detected"
      assert coverage.detection_rate >= 0.0

      # Step 8: Verify coverage breakdown
      assert Map.has_key?(coverage.categories, "injection") or
               Map.has_key?(coverage.categories, "authentication")

      # Step 9: Resolve incident
      {:ok, resolved, _} = Haunter.Eclipse.transition_incident(acked, "resolved", "analyst-01")
      assert resolved.status == "resolved"
    end
  end
end
