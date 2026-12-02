defmodule Haunter.Integrations.AnarCryAdapterTest do
  use ExUnit.Case, async: true

  alias Haunter.Integrations.AnarCryAdapter
  alias Haunter.Integrations.AnarCryAdapter.Finding

  @fixtures_dir Path.expand("../../fixtures", __DIR__)

  defp build_finding(overrides \\ %{}) do
    Map.merge(
      %{
        "module" => "SSRF",
        "endpoint" => "https://target.com/api/fetch?url=",
        "title" => "Server-Side Request Forgery",
        "severity" => "CRITICAL",
        "evidence" => "Response contains ami-id from metadata endpoint",
        "impact" => "Internal network access via SSRF",
        "reproduction" =>
          "curl -X GET 'https://target.com/api/fetch?url=http://169.254.169.254/'",
        "recommendation" => "Validate and restrict URL schemes",
        "cweId" => "CWE-918",
        "cweTitle" => "Server-Side Request Forgery (SSRF)",
        "cvssVector" => "AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N",
        "cvssScore" => 10.0
      },
      overrides
    )
  end

  describe "parse_native_finding/1" do
    test "parses complete 12-field finding" do
      raw = build_finding()
      assert {:ok, %Finding{} = f} = AnarCryAdapter.parse_native_finding(raw)
      assert f.module == "SSRF"
      assert f.endpoint == "https://target.com/api/fetch?url="
      assert f.title == "Server-Side Request Forgery"
      assert f.severity == "critical"
      assert f.cwe_id == "CWE-918"
      assert f.cvss_score == 10.0
      assert f.source_tool == "AnarCry"
    end

    test "downcases severity" do
      for {input, expected} <- [
            {"CRITICAL", "critical"},
            {"HIGH", "high"},
            {"MEDIUM", "medium"},
            {"LOW", "low"},
            {"INFO", "info"}
          ] do
        raw = build_finding(%{"severity" => input})
        assert {:ok, %Finding{severity: ^expected}} = AnarCryAdapter.parse_native_finding(raw)
      end
    end

    test "redacts JWT in evidence" do
      raw =
        build_finding(%{
          "evidence" =>
            "Token: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"
        })

      assert {:ok, %Finding{} = f} = AnarCryAdapter.parse_native_finding(raw)
      refute f.evidence =~ "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
      assert f.evidence =~ "[REDACTED]"
      assert f.redaction_count > 0
    end

    test "redacts Bearer token in evidence" do
      raw = build_finding(%{"evidence" => "Found: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig"})
      assert {:ok, %Finding{} = f} = AnarCryAdapter.parse_native_finding(raw)
      refute f.evidence =~ "eyJhbGciOiJIUzI1NiJ9"
    end

    test "redacts AWS access key in evidence" do
      raw = build_finding(%{"evidence" => "AWS Key: AKIAIOSFODNN7EXAMPLE"})
      assert {:ok, %Finding{} = f} = AnarCryAdapter.parse_native_finding(raw)
      refute f.evidence =~ "AKIAIOSFODNN7EXAMPLE"
    end

    test "redacts API key patterns" do
      raw = build_finding(%{"evidence" => "api_key=sk-proj-abc123def456ghi789"})
      assert {:ok, %Finding{} = f} = AnarCryAdapter.parse_native_finding(raw)
      refute f.evidence =~ "sk-proj-abc123def456ghi789"
    end

    test "redacts sensitive data in reproduction" do
      raw =
        build_finding(%{
          "reproduction" =>
            "curl -H 'Authorization: Bearer secrettoken123' https://target.com/api"
        })

      assert {:ok, %Finding{} = f} = AnarCryAdapter.parse_native_finding(raw)
      refute f.reproduction =~ "secrettoken123"
    end

    test "redacts Cookie in reproduction" do
      raw =
        build_finding(%{
          "reproduction" =>
            "curl -H 'Cookie: session=abc123secret; csrf=def456' https://target.com/"
        })

      assert {:ok, %Finding{} = f} = AnarCryAdapter.parse_native_finding(raw)
      refute f.reproduction =~ "abc123secret"
    end

    test "handles nullable CWE/CVSS" do
      raw =
        build_finding(%{
          "cweId" => nil,
          "cweTitle" => nil,
          "cvssVector" => nil,
          "cvssScore" => nil
        })

      assert {:ok, %Finding{} = f} = AnarCryAdapter.parse_native_finding(raw)
      assert f.cwe_id == nil
      assert f.cvss_score == nil
    end

    test "builds dedup_key from module|endpoint|title" do
      raw = build_finding()
      assert {:ok, %Finding{} = f} = AnarCryAdapter.parse_native_finding(raw)
      assert f.dedup_key == "SSRF|https://target.com/api/fetch?url=|Server-Side Request Forgery"
    end

    test "extracts host from endpoint" do
      raw = build_finding(%{"endpoint" => "https://api.target.com/users?id=1"})
      assert {:ok, %Finding{} = f} = AnarCryAdapter.parse_native_finding(raw)
      assert f.host == "api.target.com"
    end

    test "rejects invalid severity" do
      raw = build_finding(%{"severity" => "SEVERE"})
      assert {:error, {:invalid_severity, "SEVERE"}} = AnarCryAdapter.parse_native_finding(raw)
    end

    test "rejects missing required fields" do
      assert {:error, {:missing_field, "module"}} =
               AnarCryAdapter.parse_native_finding(Map.delete(build_finding(), "module"))

      assert {:error, {:missing_field, "endpoint"}} =
               AnarCryAdapter.parse_native_finding(Map.delete(build_finding(), "endpoint"))

      assert {:error, {:missing_field, "title"}} =
               AnarCryAdapter.parse_native_finding(Map.delete(build_finding(), "title"))
    end

    test "rejects non-map input" do
      assert {:error, :invalid_finding} = AnarCryAdapter.parse_native_finding("string")
    end
  end

  describe "build_dedup_key/3" do
    test "combines module|endpoint|title" do
      assert AnarCryAdapter.build_dedup_key("SQLi", "https://example.com/api", "SQL Injection") ==
               "SQLi|https://example.com/api|SQL Injection"
    end
  end

  describe "extract_host/1" do
    test "extracts host from URL" do
      assert AnarCryAdapter.extract_host("https://api.target.com/users?id=1") == "api.target.com"
    end

    test "returns nil for nil" do
      assert AnarCryAdapter.extract_host(nil) == nil
    end

    test "returns nil for non-URL string" do
      assert AnarCryAdapter.extract_host("not a url") == nil
    end
  end

  describe "import_file/2 with native JSON" do
    test "imports native findings from fixture" do
      path = Path.join(@fixtures_dir, "anarcry_findings.json")
      assert {:ok, result} = AnarCryAdapter.import_file(path)
      assert length(result.findings) >= 3
      assert MapSet.size(result.hosts) >= 1
    end

    test "counts redactions" do
      path = Path.join(@fixtures_dir, "anarcry_findings.json")
      assert {:ok, result} = AnarCryAdapter.import_file(path)
      assert result.redacted > 0
    end

    test "deduplicates findings by dedup_key" do
      path = Path.join(@fixtures_dir, "anarcry_findings.json")
      {:ok, result} = AnarCryAdapter.import_file(path)
      dedup_keys = Enum.map(result.findings, & &1.dedup_key)
      assert length(dedup_keys) == length(Enum.uniq(dedup_keys))
    end
  end

  describe "import_file/2 with SARIF" do
    test "imports SARIF fixture" do
      path = Path.join(@fixtures_dir, "anarcry_sarif.json")
      assert {:ok, result} = AnarCryAdapter.import_file(path)
      assert length(result.findings) >= 1
      assert hd(result.findings).source_tool == "AnarCry"
    end

    test "extracts CWE from SARIF rules" do
      path = Path.join(@fixtures_dir, "anarcry_sarif.json")
      {:ok, result} = AnarCryAdapter.import_file(path)
      ssrf = Enum.find(result.findings, &(&1.module == "SSRF"))

      if ssrf do
        assert ssrf.cwe_id == "CWE-918"
      end
    end
  end

  describe "import_file/2 failure scenarios" do
    test "nonexistent file" do
      assert {:error, {:file_error, :enoent}} =
               AnarCryAdapter.import_file("/tmp/no_such_file.json")
    end

    test "empty file" do
      path =
        Path.join(System.tmp_dir!(), "empty_anarcry_#{System.unique_integer([:positive])}.json")

      File.write!(path, "")

      try do
        assert {:error, :empty_file} = AnarCryAdapter.import_file(path)
      after
        File.rm(path)
      end
    end

    test "invalid JSON" do
      path =
        Path.join(System.tmp_dir!(), "bad_anarcry_#{System.unique_integer([:positive])}.json")

      File.write!(path, "{not valid json}")

      try do
        assert {:error, {:json_parse_error, _}} = AnarCryAdapter.import_file(path)
      after
        File.rm(path)
      end
    end

    test "missing findings array (non-SARIF object)" do
      path = Path.join(System.tmp_dir!(), "nofind_#{System.unique_integer([:positive])}.json")
      File.write!(path, ~s({"something": "else"}))

      try do
        assert {:error, :missing_findings_array} = AnarCryAdapter.import_file(path)
      after
        File.rm(path)
      end
    end
  end
end
