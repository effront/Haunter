defmodule Haunter.Integration.ABComparisonTest do
  use Haunter.DataCase

  @moduletag :integration

  describe "A/B rule comparison via Revenant replay" do
    test "compares old vs new rule version and reports differences" do
      events = [
        build(:event, event_type: "authentication.failure", outcome: "failure"),
        build(:event, event_type: "authentication.failure", outcome: "failure"),
        build(:event, event_type: "authentication.success", outcome: "success"),
        build(:event, event_type: "web.attack.sqli", outcome: "blocked"),
        build(:event, event_type: "network.scan", attributes: %{"ports_scanned" => 1024})
      ]

      rule_v1 =
        build(:rule,
          id: "haunter.auth.failure-threshold",
          version: 1,
          match: %{
            "all" => [
              %{"field" => "event_type", "op" => "eq", "value" => "authentication.failure"}
            ]
          }
        )

      rule_v2 =
        build(:rule,
          id: "haunter.auth.failure-threshold",
          version: 2,
          match: %{
            "all" => [
              %{"field" => "event_type", "op" => "eq", "value" => "authentication.failure"},
              %{"field" => "outcome", "op" => "eq", "value" => "failure"}
            ]
          }
        )

      {:ok, comparison} = Haunter.Revenant.compare(events, [rule_v1], [rule_v2])

      assert is_list(comparison.new_matches)
      assert is_list(comparison.removed_matches)
      assert is_list(comparison.unchanged_matches)

      assert comparison.total_events == 5
      assert comparison.v1_matches + comparison.v1_no_matches == 5
      assert comparison.v2_matches + comparison.v2_no_matches == 5
    end

    test "identical rule versions produce only unchanged matches" do
      events = [build(:event, event_type: "authentication.failure")]
      rule = build(:rule)

      {:ok, comparison} = Haunter.Revenant.compare(events, [rule], [rule])
      assert comparison.new_matches == []
      assert comparison.removed_matches == []
      assert length(comparison.unchanged_matches) > 0
    end

    test "new rule catches previously undetected events" do
      events = [
        build(:event, event_type: "web.attack.sqli"),
        build(:event, event_type: "authentication.failure")
      ]

      old_rules = [
        build(:rule,
          id: "auth-only",
          match: %{
            "all" => [
              %{"field" => "event_type", "op" => "eq", "value" => "authentication.failure"}
            ]
          }
        )
      ]

      new_rules =
        old_rules ++
          [
            build(:rule,
              id: "sqli-detect",
              match: %{
                "all" => [%{"field" => "event_type", "op" => "eq", "value" => "web.attack.sqli"}]
              }
            )
          ]

      {:ok, comparison} = Haunter.Revenant.compare(events, old_rules, new_rules)
      assert length(comparison.new_matches) >= 1
    end

    test "replay writes to separate namespace (no live notifications)" do
      events = [build(:event)]
      rules = [build(:rule)]

      {:ok, run} = Haunter.Revenant.replay(events, rules, namespace: "test-replay-001")
      assert run.namespace == "test-replay-001"
      assert run.notifications_sent == 0
    end

    test "replay is deterministic: same input produces same output" do
      events = [
        build(:event, event_id: "det-001", event_type: "authentication.failure"),
        build(:event, event_id: "det-002", event_type: "web.attack.sqli")
      ]

      rules = [
        build(:rule,
          id: "r1",
          match: %{
            "all" => [
              %{"field" => "event_type", "op" => "eq", "value" => "authentication.failure"}
            ]
          }
        ),
        build(:rule,
          id: "r2",
          match: %{
            "all" => [%{"field" => "event_type", "op" => "eq", "value" => "web.attack.sqli"}]
          }
        )
      ]

      {:ok, run1} = Haunter.Revenant.replay(events, rules, namespace: "det-run-1")
      {:ok, run2} = Haunter.Revenant.replay(events, rules, namespace: "det-run-2")

      assert run1.match_count == run2.match_count
      assert Enum.map(run1.matches, & &1.rule_id) == Enum.map(run2.matches, & &1.rule_id)
    end
  end
end
