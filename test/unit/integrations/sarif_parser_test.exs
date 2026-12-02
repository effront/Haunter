defmodule Haunter.Integrations.SarifParserTest do
  use ExUnit.Case, async: true

  alias Haunter.Integrations.SarifParser
  alias Haunter.Integrations.SarifParser.ParsedFinding

  @fixtures_dir Path.expand("../../fixtures", __DIR__)

  describe "sarif?/1" do
    test "detects SARIF by version and runs" do
      assert SarifParser.sarif?(%{"version" => "2.1.0", "runs" => []})
    end

    test "detects SARIF by schema URL" do
      assert SarifParser.sarif?(%{"$schema" => "https://something/sarif-schema-2.1.0.json"})
    end

    test "rejects non-SARIF maps" do
      refute SarifParser.sarif?(%{"findings" => []})
      refute SarifParser.sarif?(%{})
    end
  end

  describe "parse/1" do
    test "parses valid SARIF v2.1.0" do
      sarif = %{
        "version" => "2.1.0",
        "runs" => [
          %{
            "tool" => %{
              "driver" => %{
                "name" => "AnarCry",
                "version" => "2.5.0",
                "rules" => [
                  %{
                    "id" => "SQLi",
                    "properties" => %{
                      "cweId" => "CWE-89",
                      "cweTitle" => "SQL Injection",
                      "cvssVector" => "AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                      "cvssScore" => 9.8
                    }
                  }
                ]
              }
            },
            "results" => [
              %{
                "ruleId" => "SQLi",
                "message" => %{"text" => "SQL Injection Found"},
                "locations" => [
                  %{
                    "physicalLocation" => %{
                      "artifactLocation" => %{"uri" => "https://example.com/api/users"}
                    }
                  }
                ],
                "properties" => %{
                  "severity" => "CRITICAL",
                  "evidence" => "Union-based injection successful",
                  "impact" => "Database compromise",
                  "reproduction" => "curl https://example.com/api/users?id=1",
                  "recommendation" => "Use prepared statements"
                }
              }
            ]
          }
        ]
      }

      assert {:ok, [finding]} = SarifParser.parse(sarif)
      assert %ParsedFinding{} = finding
      assert finding.module == "SQLi"
      assert finding.title == "SQL Injection Found"
      assert finding.endpoint == "https://example.com/api/users"
      assert finding.severity == "critical"
      assert finding.cwe_id == "CWE-89"
      assert finding.cvss_score == 9.8
      assert finding.tool_name == "AnarCry"
      assert finding.tool_version == "2.5.0"
    end

    test "CWE from rule properties takes precedence over result properties" do
      sarif = %{
        "version" => "2.1.0",
        "runs" => [
          %{
            "tool" => %{
              "driver" => %{
                "name" => "Test",
                "rules" => [
                  %{
                    "id" => "XSS",
                    "properties" => %{"cweId" => "CWE-79"}
                  }
                ]
              }
            },
            "results" => [
              %{
                "ruleId" => "XSS",
                "message" => %{"text" => "XSS"},
                "properties" => %{
                  "severity" => "HIGH",
                  "cweId" => "CWE-80"
                }
              }
            ]
          }
        ]
      }

      assert {:ok, [finding]} = SarifParser.parse(sarif)
      assert finding.cwe_id == "CWE-79"
    end

    test "handles results with no matching rule" do
      sarif = %{
        "version" => "2.1.0",
        "runs" => [
          %{
            "tool" => %{"driver" => %{"name" => "Test", "rules" => []}},
            "results" => [
              %{
                "ruleId" => "Unknown",
                "message" => %{"text" => "Something"},
                "properties" => %{"severity" => "LOW"}
              }
            ]
          }
        ]
      }

      assert {:ok, [finding]} = SarifParser.parse(sarif)
      assert finding.module == "Unknown"
      assert finding.cwe_id == nil
    end

    test "handles multiple runs" do
      sarif = %{
        "version" => "2.1.0",
        "runs" => [
          %{
            "tool" => %{"driver" => %{"name" => "Tool1", "rules" => []}},
            "results" => [
              %{
                "ruleId" => "A",
                "message" => %{"text" => "Finding A"},
                "properties" => %{"severity" => "HIGH"}
              }
            ]
          },
          %{
            "tool" => %{"driver" => %{"name" => "Tool2", "rules" => []}},
            "results" => [
              %{
                "ruleId" => "B",
                "message" => %{"text" => "Finding B"},
                "properties" => %{"severity" => "LOW"}
              }
            ]
          }
        ]
      }

      assert {:ok, findings} = SarifParser.parse(sarif)
      assert length(findings) == 2
      assert Enum.at(findings, 0).tool_name == "Tool1"
      assert Enum.at(findings, 1).tool_name == "Tool2"
    end

    test "handles missing locations gracefully" do
      sarif = %{
        "version" => "2.1.0",
        "runs" => [
          %{
            "tool" => %{"driver" => %{"name" => "Test", "rules" => []}},
            "results" => [
              %{
                "ruleId" => "X",
                "message" => %{"text" => "No location"},
                "properties" => %{"severity" => "INFO"}
              }
            ]
          }
        ]
      }

      assert {:ok, [finding]} = SarifParser.parse(sarif)
      assert finding.endpoint == nil
    end

    test "rejects unsupported SARIF version" do
      assert {:error, {:unsupported_sarif_version, "1.0.0"}} =
               SarifParser.parse(%{"version" => "1.0.0", "runs" => []})
    end

    test "rejects invalid structure" do
      assert {:error, :invalid_sarif} = SarifParser.parse(%{"something" => "else"})
      assert {:error, :invalid_sarif} = SarifParser.parse("not a map")
    end

    test "handles empty runs" do
      assert {:ok, []} = SarifParser.parse(%{"version" => "2.1.0", "runs" => []})
    end

    test "parses actual SARIF fixture file" do
      path = Path.join(@fixtures_dir, "anarcry_sarif.json")

      if File.exists?(path) do
        {:ok, content} = File.read(path)
        {:ok, data} = Jason.decode(content)
        assert {:ok, findings} = SarifParser.parse(data)
        assert length(findings) >= 1

        ssrf = Enum.find(findings, &(&1.module == "SSRF"))
        assert ssrf != nil
        assert ssrf.cwe_id == "CWE-918"
      end
    end
  end
end
