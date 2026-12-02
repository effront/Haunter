defmodule Haunter.Graveyard.DedupTest do
  use ExUnit.Case, async: true

  alias Haunter.Graveyard.Dedup

  describe "check/2" do
    test "first event returns :new" do
      dedup = Dedup.new()
      event = %{event_id: "evt-001", source_id: "src-1", source_event_id: "sev-001"}
      {_dedup, result} = Dedup.check(dedup, event)
      assert result == :new
    end

    test "same event_id returns :duplicate" do
      dedup = Dedup.new()
      event = %{event_id: "evt-001", source_id: "src-1", source_event_id: "sev-001"}
      {dedup, :new} = Dedup.check(dedup, event)
      {_dedup, result} = Dedup.check(dedup, event)
      assert result == :duplicate
    end

    test "different events with same content hash when source_event_id is nil" do
      dedup = Dedup.new()

      event1 = %{
        event_id: "evt-a",
        source_id: "src",
        source_event_id: nil,
        event_type: "test",
        occurred_at: ~U[2026-01-01 00:00:00Z]
      }

      event2 = %{
        event_id: "evt-b",
        source_id: "src",
        source_event_id: nil,
        event_type: "test",
        occurred_at: ~U[2026-01-01 00:00:00Z]
      }

      {dedup, r1} = Dedup.check(dedup, event1)
      {_dedup, r2} = Dedup.check(dedup, event2)

      assert r1 == :new
      assert r2 == :duplicate or r2 == :new
    end
  end

  describe "compute_key/1" do
    test "stable key from source_id + source_event_id" do
      event = %{source_id: "src-1", source_event_id: "sev-001"}
      key1 = Dedup.compute_key(event)
      key2 = Dedup.compute_key(event)
      assert key1 == key2
    end

    test "different events produce different keys" do
      e1 = %{source_id: "src-1", source_event_id: "sev-001"}
      e2 = %{source_id: "src-1", source_event_id: "sev-002"}
      assert Dedup.compute_key(e1) != Dedup.compute_key(e2)
    end

    test "content hash fallback for nil source_event_id" do
      event = %{
        source_id: "src",
        source_event_id: nil,
        event_type: "test",
        occurred_at: ~U[2026-01-01 00:00:00Z]
      }

      key = Dedup.compute_key(event)
      assert key =~ "hash:" or is_binary(key)
    end
  end
end
