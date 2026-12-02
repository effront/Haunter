defmodule Haunter.Property.NormalizerPropertyTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Haunter.Specter.Normalizer

  @moduletag :property

  property "any valid event map normalizes without crash" do
    check all(
            source_id <- string(:alphanumeric, min_length: 1, max_length: 50),
            event_type <-
              member_of(
                ~w(authentication.failure authentication.success network.scan web.attack.sqli)
              ),
            category <- member_of(~w(authentication network intrusion_detection reconnaissance))
          ) do
      event = %{
        schema_version: 1,
        event_id: "evt-#{System.unique_integer([:positive])}",
        source_id: source_id,
        source_event_id: "src-#{System.unique_integer([:positive])}",
        occurred_at: DateTime.utc_now(),
        ingested_at: DateTime.utc_now(),
        event_type: event_type,
        category: category,
        actor: %{"id" => "test"},
        network: %{"source_ip" => "10.0.0.1"},
        outcome: "failure",
        attributes: %{},
        tags: ["test"]
      }

      result = Normalizer.normalize(event)
      assert match?({:ok, _}, result) or match?({:error, _}, result)
    end
  end

  property "idempotency key is deterministic for same input" do
    check all(
            source_id <- string(:alphanumeric, min_length: 1, max_length: 20),
            source_event_id <- string(:alphanumeric, min_length: 1, max_length: 20)
          ) do
      event = %{
        schema_version: 1,
        event_id: "evt-prop",
        source_id: source_id,
        source_event_id: source_event_id,
        occurred_at: ~U[2026-01-01 00:00:00Z],
        ingested_at: ~U[2026-01-01 00:00:00Z],
        event_type: "test",
        category: "test",
        actor: %{"id" => "test"},
        network: %{},
        outcome: "unknown",
        attributes: %{},
        tags: []
      }

      {:ok, n1} = Normalizer.normalize(event)
      {:ok, n2} = Normalizer.normalize(event)
      assert n1.idempotency_key == n2.idempotency_key
    end
  end

  property "oversized events are always rejected" do
    check all(size <- integer(2_000_000..5_000_000)) do
      event = %{
        schema_version: 1,
        event_id: "evt-big",
        source_id: "src",
        occurred_at: DateTime.utc_now(),
        event_type: "test",
        category: "test",
        attributes: %{"data" => String.duplicate("x", size)}
      }

      assert {:error, :oversized} = Normalizer.normalize(event)
    end
  end

  property "redaction never crashes on random input" do
    check all(input <- one_of([string(:printable), binary(), constant(nil), constant("")])) do
      result = Normalizer.safe_redact(input)
      assert is_binary(result) or is_nil(result)
    end
  end
end
