defmodule Haunter.Phantom.EngineTest do
  use ExUnit.Case, async: true

  alias Haunter.Phantom.Engine

  import Haunter.Factory

  describe "evaluate/2" do
    test "single predicate match returns alert data" do
      rule = compiled_rule(:eq, "event_type", "authentication.failure")
      event = build(:event, event_type: "authentication.failure")

      assert {:match, result} = Engine.evaluate(event, rule)
      assert result.rule_id == rule.id
      assert result.matched_predicates != []
    end

    test "single predicate non-match returns :no_match" do
      rule = compiled_rule(:eq, "event_type", "authentication.failure")
      event = build(:event, event_type: "authentication.success")

      assert :no_match = Engine.evaluate(event, rule)
    end

    test "all (AND) combinator requires all predicates to match" do
      rule =
        compiled_rule_all([
          {"event_type", :eq, "authentication.failure"},
          {"outcome", :eq, "failure"}
        ])

      matching = build(:event, event_type: "authentication.failure", outcome: "failure")
      partial = build(:event, event_type: "authentication.failure", outcome: "success")

      assert {:match, _} = Engine.evaluate(matching, rule)
      assert :no_match = Engine.evaluate(partial, rule)
    end

    test "any (OR) combinator matches if at least one predicate matches" do
      rule =
        compiled_rule_any([
          {"event_type", :eq, "authentication.failure"},
          {"event_type", :eq, "authorization.violation"}
        ])

      event1 = build(:event, event_type: "authentication.failure")
      event2 = build(:event, event_type: "authorization.violation")
      event3 = build(:event, event_type: "network.scan")

      assert {:match, _} = Engine.evaluate(event1, rule)
      assert {:match, _} = Engine.evaluate(event2, rule)
      assert :no_match = Engine.evaluate(event3, rule)
    end

    test "not combinator inverts match result" do
      rule = compiled_rule_not("tags", :contains, "benign")

      suspicious = build(:event, tags: ["lab", "suspicious"])
      benign = build(:event, tags: ["lab", "benign"])

      assert {:match, _} = Engine.evaluate(suspicious, rule)
      assert :no_match = Engine.evaluate(benign, rule)
    end

    test "nested field resolution via dot notation" do
      rule = compiled_rule(:eq, "network.source_ip", "192.0.2.10")

      event = build(:event, network: %{"source_ip" => "192.0.2.10"})
      assert {:match, _} = Engine.evaluate(event, rule)

      event2 = build(:event, network: %{"source_ip" => "10.0.0.1"})
      assert :no_match = Engine.evaluate(event2, rule)
    end

    test "matched result includes all matched predicates" do
      rule =
        compiled_rule_all([
          {"event_type", :eq, "authentication.failure"},
          {"outcome", :eq, "failure"}
        ])

      event = build(:event, event_type: "authentication.failure", outcome: "failure")

      assert {:match, result} = Engine.evaluate(event, rule)
      assert length(result.matched_predicates) == 2
    end

    test "event with missing field for predicate returns no_match, not error" do
      rule = compiled_rule(:eq, "attributes.nonexistent_field", "value")
      event = build(:event, attributes: %{"service" => "sshd"})

      assert :no_match = Engine.evaluate(event, rule)
    end

    test "regex predicate matches pattern" do
      rule = compiled_rule(:regex, "actor.id", "^attacker-\\d+$")
      event = build(:event, actor: %{"id" => "attacker-01"})

      assert {:match, _} = Engine.evaluate(event, rule)
    end

    test "regex predicate does not match non-matching input" do
      rule = compiled_rule(:regex, "actor.id", "^attacker-\\d+$")
      event = build(:event, actor: %{"id" => "legitimate-user"})

      assert :no_match = Engine.evaluate(event, rule)
    end

    test "comparison operators work with numeric values" do
      rule_gt = compiled_rule(:gt, "attributes.ports_scanned", 100)
      event_high = build(:event, attributes: %{"ports_scanned" => 200})
      event_low = build(:event, attributes: %{"ports_scanned" => 50})

      assert {:match, _} = Engine.evaluate(event_high, rule_gt)
      assert :no_match = Engine.evaluate(event_low, rule_gt)
    end

    test "in operator checks membership" do
      rule = compiled_rule(:in, "severity", ["high", "critical"])
      high = build(:event, severity: "high")
      low = build(:event, severity: "low")

      assert {:match, _} = Engine.evaluate(high, rule)
      assert :no_match = Engine.evaluate(low, rule)
    end

    test "exists operator checks field presence" do
      rule = compiled_rule(:exists, "network.source_ip", true)
      with_ip = build(:event, network: %{"source_ip" => "10.0.0.1"})
      without_ip = build(:event, network: %{})

      assert {:match, _} = Engine.evaluate(with_ip, rule)
      assert :no_match = Engine.evaluate(without_ip, rule)
    end

    test "empty rules list produces no matches" do
      event = build(:event)
      assert [] = Engine.evaluate_all(event, [])
    end

    test "evaluate_all returns all matching rules" do
      rule1 = compiled_rule(:eq, "event_type", "authentication.failure")
      rule2 = compiled_rule(:eq, "outcome", "failure")
      rule3 = compiled_rule(:eq, "event_type", "network.scan")

      event = build(:event, event_type: "authentication.failure", outcome: "failure")
      matches = Engine.evaluate_all(event, [rule1, rule2, rule3])

      assert length(matches) == 2
    end
  end

  # Helper functions to build compiled rule structs for testing
  defp compiled_rule(op, field, value) do
    %{
      id: "test.rule.#{field}",
      version: 1,
      hash: "test-hash",
      severity: "medium",
      combinator: :all,
      predicates: [
        %{field_path: String.split(field, "."), op: op, value: value}
      ]
    }
  end

  defp compiled_rule_all(predicates) do
    %{
      id: "test.rule.all",
      version: 1,
      hash: "test-hash",
      severity: "medium",
      combinator: :all,
      predicates:
        Enum.map(predicates, fn {field, op, value} ->
          %{field_path: String.split(field, "."), op: op, value: value}
        end)
    }
  end

  defp compiled_rule_any(predicates) do
    %{
      id: "test.rule.any",
      version: 1,
      hash: "test-hash",
      severity: "medium",
      combinator: :any,
      predicates:
        Enum.map(predicates, fn {field, op, value} ->
          %{field_path: String.split(field, "."), op: op, value: value}
        end)
    }
  end

  defp compiled_rule_not(field, op, value) do
    %{
      id: "test.rule.not",
      version: 1,
      hash: "test-hash",
      severity: "medium",
      combinator: :not,
      predicates: [
        %{field_path: String.split(field, "."), op: op, value: value}
      ]
    }
  end
end
