defmodule Haunter.Property.EnginePropertyTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Haunter.Phantom.Engine

  @moduletag :property

  property "random events against random rules never crash" do
    check all(
            event_type <- string(:alphanumeric, min_length: 1, max_length: 30),
            field <- member_of(~w(event_type category outcome)),
            op <- member_of([:eq, :neq, :contains]),
            value <- string(:alphanumeric, min_length: 1, max_length: 20)
          ) do
      event = %{
        event_id: "evt-prop",
        event_type: event_type,
        category: "test",
        outcome: "unknown",
        attributes: %{},
        network: %{},
        actor: %{"id" => "test"}
      }

      rule = %{
        id: "prop-rule",
        version: 1,
        hash: "prop-hash",
        severity: "medium",
        combinator: :all,
        predicates: [%{field_path: [field], op: op, value: value}]
      }

      result = Engine.evaluate(event, rule)
      assert result in [:no_match] or match?({:match, _}, result)
    end
  end

  property "match results always include rule reference" do
    check all(event_type <- constant("authentication.failure")) do
      event = %{event_type: event_type, attributes: %{}, network: %{}, actor: %{}}

      rule = %{
        id: "ref-rule",
        version: 1,
        hash: "ref-hash",
        severity: "high",
        combinator: :all,
        predicates: [%{field_path: ["event_type"], op: :eq, value: "authentication.failure"}]
      }

      case Engine.evaluate(event, rule) do
        {:match, result} ->
          assert result.rule_id == "ref-rule"
          assert result.rule_version == 1

        :no_match ->
          :ok
      end
    end
  end

  property "empty rules produce no matches for any event" do
    check all(event_type <- string(:alphanumeric, min_length: 1)) do
      event = %{event_type: event_type, attributes: %{}, network: %{}}
      assert Engine.evaluate_all(event, []) == []
    end
  end

  property "predicates on missing fields fail gracefully" do
    check all(field <- string(:alphanumeric, min_length: 1, max_length: 20)) do
      event = %{event_type: "test", attributes: %{}}

      rule = %{
        id: "miss-rule",
        version: 1,
        hash: "miss-hash",
        severity: "low",
        combinator: :all,
        predicates: [%{field_path: [field], op: :eq, value: "anything"}]
      }

      result = Engine.evaluate(event, rule)
      assert result == :no_match or match?({:match, _}, result)
    end
  end
end
