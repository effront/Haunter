defmodule Haunter.Phantom.CompilerTest do
  use ExUnit.Case, async: true

  alias Haunter.Phantom.Compiler

  describe "compile/1" do
    test "compiles a valid YAML rule definition" do
      rule_def = %{
        "schema_version" => 1,
        "id" => "test.rule.001",
        "version" => 1,
        "name" => "Test Rule",
        "status" => "active",
        "severity" => "medium",
        "match" => %{
          "all" => [
            %{"field" => "event_type", "op" => "eq", "value" => "authentication.failure"}
          ]
        }
      }

      assert {:ok, compiled} = Compiler.compile(rule_def)
      assert compiled.id == "test.rule.001"
      assert compiled.version == 1
      assert is_function(compiled.matcher, 1) or is_list(compiled.predicates)
    end

    test "compiles equality operator" do
      rule = rule_with_predicate("event_type", "eq", "authentication.failure")
      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.predicates != []
    end

    test "compiles inequality operator" do
      rule = rule_with_predicate("event_type", "neq", "authentication.success")
      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.predicates != []
    end

    test "compiles 'in' membership operator" do
      rule = rule_with_predicate("severity", "in", ["high", "critical"])
      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.predicates != []
    end

    test "compiles 'not_in' operator" do
      rule = rule_with_predicate("status", "not_in", ["closed", "dismissed"])
      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.predicates != []
    end

    test "compiles 'exists' operator" do
      rule = rule_with_predicate("network.source_ip", "exists", true)
      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.predicates != []
    end

    test "compiles 'not_exists' operator" do
      rule = rule_with_predicate("network.destination_ip", "not_exists", true)
      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.predicates != []
    end

    test "compiles 'contains' operator" do
      rule = rule_with_predicate("attributes.url", "contains", "/admin")
      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.predicates != []
    end

    test "compiles 'starts_with' operator" do
      rule = rule_with_predicate("event_type", "starts_with", "authentication.")
      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.predicates != []
    end

    test "compiles 'ends_with' operator" do
      rule = rule_with_predicate("event_type", "ends_with", ".failure")
      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.predicates != []
    end

    test "compiles 'regex' operator with valid bounded pattern" do
      rule = rule_with_predicate("actor.id", "regex", "^user-\\d{1,5}$")
      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.predicates != []
    end

    test "rejects regex pattern exceeding max length" do
      long_pattern = String.duplicate("a", 2000)
      rule = rule_with_predicate("actor.id", "regex", long_pattern)
      assert {:error, %{reason: :regex_too_long}} = Compiler.compile(rule)
    end

    test "compiles comparison operators gt, gte, lt, lte" do
      for op <- ~w(gt gte lt lte) do
        rule = rule_with_predicate("cvss_score", op, 7.0)
        assert {:ok, _compiled} = Compiler.compile(rule), "Failed for operator: #{op}"
      end
    end

    test "compiles boolean AND (all) combinator" do
      rule = %{
        "schema_version" => 1,
        "id" => "test.bool.and",
        "version" => 1,
        "name" => "AND Test",
        "status" => "active",
        "severity" => "high",
        "match" => %{
          "all" => [
            %{"field" => "event_type", "op" => "eq", "value" => "authentication.failure"},
            %{"field" => "outcome", "op" => "eq", "value" => "failure"}
          ]
        }
      }

      assert {:ok, compiled} = Compiler.compile(rule)
      assert length(compiled.predicates) == 2
    end

    test "compiles boolean OR (any) combinator" do
      rule = %{
        "schema_version" => 1,
        "id" => "test.bool.or",
        "version" => 1,
        "name" => "OR Test",
        "status" => "active",
        "severity" => "medium",
        "match" => %{
          "any" => [
            %{"field" => "event_type", "op" => "eq", "value" => "authentication.failure"},
            %{"field" => "event_type", "op" => "eq", "value" => "authorization.violation"}
          ]
        }
      }

      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.combinator == :any
    end

    test "compiles boolean NOT combinator" do
      rule = %{
        "schema_version" => 1,
        "id" => "test.bool.not",
        "version" => 1,
        "name" => "NOT Test",
        "status" => "active",
        "severity" => "low",
        "match" => %{
          "not" => %{"field" => "tags", "op" => "contains", "value" => "benign"}
        }
      }

      assert {:ok, compiled} = Compiler.compile(rule)
      assert compiled.combinator == :not
    end

    test "supports nested field resolution with dot notation" do
      rule = rule_with_predicate("network.source_ip", "eq", "192.0.2.10")
      assert {:ok, compiled} = Compiler.compile(rule)
      assert hd(compiled.predicates).field_path == ["network", "source_ip"]
    end

    test "rejects rule missing required id" do
      rule = %{
        "schema_version" => 1,
        "version" => 1,
        "name" => "No ID",
        "status" => "active",
        "severity" => "low",
        "match" => %{"all" => [%{"field" => "x", "op" => "eq", "value" => "y"}]}
      }

      assert {:error, %{field: :id}} = Compiler.compile(rule)
    end

    test "rejects rule missing match block" do
      rule = %{
        "schema_version" => 1,
        "id" => "test.no.match",
        "version" => 1,
        "name" => "No Match",
        "status" => "active",
        "severity" => "low"
      }

      assert {:error, %{field: :match}} = Compiler.compile(rule)
    end

    test "rejects unknown operator" do
      rule = rule_with_predicate("event_type", "like", "auth%")
      assert {:error, %{reason: :unknown_operator}} = Compiler.compile(rule)
    end

    test "hash computation is deterministic" do
      rule = rule_with_predicate("event_type", "eq", "auth.failure")
      {:ok, c1} = Compiler.compile(rule)
      {:ok, c2} = Compiler.compile(rule)
      assert c1.hash == c2.hash
    end

    test "hash changes when rule definition changes" do
      rule1 = rule_with_predicate("event_type", "eq", "auth.failure")
      rule2 = rule_with_predicate("event_type", "eq", "auth.success")
      {:ok, c1} = Compiler.compile(rule1)
      {:ok, c2} = Compiler.compile(rule2)
      assert c1.hash != c2.hash
    end
  end

  defp rule_with_predicate(field, op, value) do
    %{
      "schema_version" => 1,
      "id" => "test.pred.#{field}.#{op}",
      "version" => 1,
      "name" => "Predicate Test",
      "status" => "active",
      "severity" => "medium",
      "match" => %{
        "all" => [%{"field" => field, "op" => op, "value" => value}]
      }
    }
  end
end
