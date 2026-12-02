defmodule Haunter.Integration.ImportTest do
  use Haunter.DataCase

  @moduletag :integration

  describe "OhmZ import" do
    test "imports JSON file and creates asset observations" do
      records = ohmz_scan_json()

      assert {:ok, result} =
               Haunter.Integrations.OhmzAdapter.import(records, tenant_id: "test-tenant")

      assert result.observations_created >= 4
      assert result.assets_created >= 2
    end

    test "imports NDJSON file with same result" do
      records = ohmz_scan_ndjson()

      assert {:ok, result} =
               Haunter.Integrations.OhmzAdapter.import(records, tenant_id: "test-tenant")

      assert result.observations_created == 4
    end

    test "handles empty file gracefully" do
      assert {:ok, result} = Haunter.Integrations.OhmzAdapter.import([], tenant_id: "test-tenant")
      assert result.observations_created == 0
    end

    test "rejects malformed records with error details" do
      records = [%{"invalid" => true}]

      assert {:error, errors} =
               Haunter.Integrations.OhmzAdapter.import(records, tenant_id: "test-tenant")

      assert length(errors) > 0
    end
  end

  describe "AnarCry import" do
    test "imports native JSON findings with evidence redacted" do
      findings = anarcry_findings_json()

      assert {:ok, result} =
               Haunter.Integrations.AnarcryAdapter.import(findings, tenant_id: "test-tenant")

      assert result.findings_created == 5
      assert result.findings_with_redacted_evidence == result.findings_created
    end

    test "imports SARIF format with same findings" do
      sarif = anarcry_sarif_json()

      assert {:ok, result} =
               Haunter.Integrations.AnarcryAdapter.import_sarif(sarif, tenant_id: "test-tenant")

      assert result.findings_created == 2
    end

    test "deduplicates on reimport" do
      findings = anarcry_findings_json()
      {:ok, r1} = Haunter.Integrations.AnarcryAdapter.import(findings, tenant_id: "test-tenant")
      {:ok, r2} = Haunter.Integrations.AnarcryAdapter.import(findings, tenant_id: "test-tenant")
      assert r1.findings_created == 5
      assert r2.findings_created == 0
      assert r2.findings_deduplicated == 5
    end

    test "links findings to assets by host extraction" do
      findings = [build(:anarcry_finding, %{"endpoint" => "https://192.168.1.10/api"})]

      {:ok, result} =
        Haunter.Integrations.AnarcryAdapter.import(findings, tenant_id: "test-tenant")

      assert result.findings_created == 1
      assert result.assets_linked >= 1
    end
  end

  describe "Purple Team coverage after import" do
    test "computes coverage from imported OhmZ and AnarCry data" do
      ohmz_scan_json()
      |> Haunter.Integrations.OhmzAdapter.import(tenant_id: "test-tenant")

      anarcry_findings_json()
      |> Haunter.Integrations.AnarcryAdapter.import(tenant_id: "test-tenant")

      manifest = purple_team_manifest()
      events = events_ndjson()

      {:ok, _} = Haunter.Pipeline.process_batch(events, [])

      {:ok, report} = Haunter.Integrations.PurpleTeam.run(manifest, tenant_id: "test-tenant")
      assert report.total > 0
      assert report.detected >= 0
      assert report.detection_rate >= 0.0
    end
  end
end
