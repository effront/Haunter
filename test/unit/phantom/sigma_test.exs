defmodule Haunter.Phantom.SigmaTest do
  use ExUnit.Case, async: true

  alias Haunter.Phantom.Sigma

  describe "translate/1" do
    test "translates basic Sigma rule with selection" do
      sigma = %{
        "title" => "Failed SSH Login",
        "id" => "sigma-001",
        "status" => "test",
        "level" => "medium",
        "logsource" => %{"category" => "authentication"},
        "detection" => %{
          "selection" => %{"event_type" => "authentication.failure"},
          "condition" => "selection"
        }
      }

      assert {:ok, native} = Sigma.translate(sigma)
      assert native["id"] =~ "sigma-001"
      assert native["severity"] == "medium"
      assert native["match"]["all"] != nil
    end

    test "translates condition with 'selection and not filter'" do
      sigma = %{
        "title" => "Filtered Login",
        "id" => "sigma-002",
        "status" => "test",
        "level" => "high",
        "logsource" => %{"category" => "authentication"},
        "detection" => %{
          "selection" => %{"event_type" => "authentication.failure"},
          "filter" => %{"actor.id" => "service-account"},
          "condition" => "selection and not filter"
        }
      }

      assert {:ok, native} = Sigma.translate(sigma)
      assert native["match"]["all"] != nil
    end

    test "maps Sigma levels to Haunter severity" do
      levels = %{
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        "informational" => "info"
      }

      for {sigma_level, haunter_severity} <- levels do
        sigma = basic_sigma(level: sigma_level)
        assert {:ok, native} = Sigma.translate(sigma)
        assert native["severity"] == haunter_severity
      end
    end

    test "returns error for unsupported constructs with details" do
      sigma = %{
        "title" => "Unsupported",
        "id" => "sigma-bad",
        "status" => "test",
        "level" => "medium",
        "logsource" => %{"category" => "process_creation"},
        "detection" => %{
          "selection" => %{"event_type|base64offset" => "test"},
          "condition" => "selection | count() > 5"
        }
      }

      assert {:error, %{unsupported: unsupported}} = Sigma.translate(sigma)
      assert is_list(unsupported)
      assert length(unsupported) > 0
    end

    test "handles multiple field values as OR" do
      sigma = %{
        "title" => "Multi Value",
        "id" => "sigma-multi",
        "status" => "test",
        "level" => "low",
        "logsource" => %{"category" => "authentication"},
        "detection" => %{
          "selection" => %{"event_type" => ["authentication.failure", "authentication.lockout"]},
          "condition" => "selection"
        }
      }

      assert {:ok, native} = Sigma.translate(sigma)
      assert native["match"] != nil
    end

    test "returns error for missing detection block" do
      sigma = %{
        "title" => "No Detection",
        "id" => "sigma-nodetect",
        "status" => "test",
        "level" => "low",
        "logsource" => %{"category" => "auth"}
      }

      assert {:error, %{field: :detection}} = Sigma.translate(sigma)
    end
  end

  defp basic_sigma(opts) do
    %{
      "title" => "Test Sigma Rule",
      "id" => "sigma-test",
      "status" => "test",
      "level" => Keyword.get(opts, :level, "medium"),
      "logsource" => %{"category" => "authentication"},
      "detection" => %{
        "selection" => %{"event_type" => "authentication.failure"},
        "condition" => "selection"
      }
    }
  end
end
