defmodule Haunter.Factory do
  @moduledoc false

  def build(type, attrs \\ %{})

  def build(:event, attrs) do
    %{
      schema_version: 1,
      event_id: "evt-#{unique_id()}",
      source_id: "test-source",
      source_event_id: "src-#{unique_id()}",
      occurred_at: DateTime.utc_now(),
      ingested_at: DateTime.utc_now(),
      event_type: "authentication.failure",
      category: "authentication",
      tenant_id: "test-tenant",
      asset_id: "asset-test-01",
      actor: %{"id" => "test-user"},
      network: %{"source_ip" => "192.0.2.10"},
      outcome: "failure",
      attributes: %{"service" => "sshd"},
      raw_ref: nil,
      tags: ["test"]
    }
    |> Map.merge(Map.new(attrs))
  end

  def build(:alert, attrs) do
    %{
      alert_id: "alt-#{unique_id()}",
      rule_id: "haunter.auth.failure-threshold",
      rule_version: 1,
      rule_hash: "abc123",
      severity: "medium",
      confidence: 0.8,
      status: "new",
      tenant_id: "test-tenant",
      event_ids: ["evt-001", "evt-002"],
      matched_predicates: [
        %{"field" => "event_type", "op" => "eq", "value" => "authentication.failure"}
      ],
      created_at: DateTime.utc_now()
    }
    |> Map.merge(Map.new(attrs))
  end

  def build(:incident, attrs) do
    %{
      incident_id: "inc-#{unique_id()}",
      title: "Suspicious authentication activity",
      priority: "high",
      status: "new",
      assignee: nil,
      tenant_id: "test-tenant",
      alert_ids: ["alt-001"],
      opened_at: DateTime.utc_now(),
      notes: []
    }
    |> Map.merge(Map.new(attrs))
  end

  def build(:asset, attrs) do
    %{
      asset_id: "asset-#{unique_id()}",
      identifiers: %{"ip" => "192.168.1.10", "hostname" => "web-01"},
      owner: "ops-team",
      criticality: 0.7,
      tenant_id: "test-tenant",
      first_seen: DateTime.utc_now(),
      last_seen: DateTime.utc_now()
    }
    |> Map.merge(Map.new(attrs))
  end

  def build(:finding, attrs) do
    %{
      finding_id: "fnd-#{unique_id()}",
      external_id: "SSRF|https://target.com/api|SSRF Detected",
      source: "anarcry",
      module: "SSRF",
      endpoint: "https://target.com/api/fetch?url=",
      title: "Server-Side Request Forgery",
      severity: "critical",
      evidence: "[REDACTED]",
      impact: "Internal network access",
      reproduction: "[REDACTED]",
      recommendation: "Validate URL schemes",
      cwe_id: "CWE-918",
      cwe_title: "Server-Side Request Forgery (SSRF)",
      cvss_vector: "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
      cvss_score: 10.0,
      asset_id: "asset-test-01",
      tenant_id: "test-tenant",
      status: "open",
      confidence: 1.0
    }
    |> Map.merge(Map.new(attrs))
  end

  def build(:observation, attrs) do
    %{
      observation_id: "obs-#{unique_id()}",
      asset_id: "asset-test-01",
      source: "ohmz",
      observed_at: DateTime.utc_now(),
      ip: "192.168.1.10",
      port: 443,
      protocol: "tcp",
      status: "open",
      service: "https",
      version: "nginx/1.25.3",
      tls: true,
      rtt_us: 1250,
      tenant_id: "test-tenant"
    }
    |> Map.merge(Map.new(attrs))
  end

  def build(:rule, attrs) do
    %{
      schema_version: 1,
      id: "haunter.test.rule-#{unique_id()}",
      version: 1,
      name: "Test Rule",
      status: "active",
      severity: "medium",
      match: %{
        "all" => [
          %{"field" => "event_type", "op" => "eq", "value" => "authentication.failure"}
        ]
      },
      aggregate: nil,
      metadata: %{
        "attack_techniques" => ["T1110"],
        "description" => "Test detection rule"
      }
    }
    |> Map.merge(Map.new(attrs))
  end

  def build(:indicator, attrs) do
    %{
      indicator_id: "ioc-#{unique_id()}",
      type: "ip",
      value: "198.51.100.1",
      source: "local-feed",
      confidence: 0.9,
      tenant_id: "test-tenant",
      expires_at: DateTime.add(DateTime.utc_now(), 86400, :second),
      created_at: DateTime.utc_now()
    }
    |> Map.merge(Map.new(attrs))
  end

  def build(:suppression, attrs) do
    %{
      suppression_id: "sup-#{unique_id()}",
      scope: %{"rule_id" => "haunter.auth.failure-threshold", "asset_id" => "asset-test-01"},
      reason: "Known benign test traffic",
      author: "analyst-01",
      tenant_id: "test-tenant",
      expires_at: DateTime.add(DateTime.utc_now(), 3600, :second),
      created_at: DateTime.utc_now()
    }
    |> Map.merge(Map.new(attrs))
  end

  def build(:ohmz_scan_record, attrs) do
    %{
      "ip" => 3_232_235_786,
      "port" => 443,
      "protocol" => "tcp",
      "status" => "open",
      "service" => "https",
      "version" => "nginx/1.25.3",
      "extra" => "Ubuntu",
      "tls" => true,
      "scripts" => "http-title: Dashboard | http-robots: 3 disallowed",
      "rtt_us" => 1250,
      "timestamp" => 1_732_886_400
    }
    |> Map.merge(Map.new(attrs))
  end

  def build(:anarcry_finding, attrs) do
    %{
      "module" => "SSRF",
      "endpoint" => "https://target.com/api/fetch?url=",
      "title" => "Server-Side Request Forgery - Internal Network Access",
      "severity" => "CRITICAL",
      "evidence" => "Response contains ami-id from AWS metadata endpoint",
      "impact" => "Internal network access",
      "reproduction" => "curl -X GET 'https://target.com/api/fetch?url=http://169.254.169.254/'",
      "recommendation" => "Validate URL schemes",
      "cweId" => "CWE-918",
      "cweTitle" => "Server-Side Request Forgery (SSRF)",
      "cvssVector" => "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
      "cvssScore" => 10.0
    }
    |> Map.merge(Map.new(attrs))
  end

  def build(:backend_result, attrs) do
    %{
      schema_version: "1.0.0",
      backend: "haunter",
      type: "events",
      request_id: "req-#{unique_id()}",
      data: [],
      metadata: %{
        duration_ms: 42,
        from_cache: false,
        observed_at: DateTime.utc_now() |> DateTime.to_iso8601(),
        next_cursor: nil
      }
    }
    |> Map.merge(Map.new(attrs))
  end

  defp unique_id,
    do: :crypto.strong_rand_bytes(8) |> Base.hex_encode32(case: :lower, padding: false)
end
