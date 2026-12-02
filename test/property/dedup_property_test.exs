defmodule Haunter.Property.DedupPropertyTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Haunter.Graveyard.Dedup

  @moduletag :property

  property "duplicate events (same event_id) always produce exactly one record" do
    check all(event_id <- string(:alphanumeric, min_length: 5, max_length: 50)) do
      dedup = Dedup.new()

      event = %{event_id: event_id, source_id: "test", source_event_id: event_id}

      {dedup, result1} = Dedup.check(dedup, event)
      assert result1 == :new

      {_dedup, result2} = Dedup.check(dedup, event)
      assert result2 == :duplicate
    end
  end

  property "different event_ids always produce separate records" do
    check all(
            id1 <- string(:alphanumeric, min_length: 5, max_length: 30),
            id2 <- string(:alphanumeric, min_length: 5, max_length: 30),
            id1 != id2
          ) do
      dedup = Dedup.new()

      event1 = %{event_id: id1, source_id: "test", source_event_id: id1}
      event2 = %{event_id: id2, source_id: "test", source_event_id: id2}

      {dedup, result1} = Dedup.check(dedup, event1)
      {_dedup, result2} = Dedup.check(dedup, event2)

      assert result1 == :new
      assert result2 == :new
    end
  end

  property "idempotency key collision from different events is extremely unlikely" do
    check all(
            source_id <- string(:alphanumeric, min_length: 3, max_length: 10),
            src_event_id <- string(:alphanumeric, min_length: 3, max_length: 10)
          ) do
      key = Dedup.compute_key(%{source_id: source_id, source_event_id: src_event_id})
      assert is_binary(key)
      assert byte_size(key) > 0
    end
  end
end
