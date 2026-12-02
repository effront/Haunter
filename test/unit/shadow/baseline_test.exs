defmodule Haunter.Shadow.BaselineTest do
  use ExUnit.Case, async: true

  alias Haunter.Shadow.Baseline

  describe "threshold detection" do
    test "detects N failures within configured window" do
      baseline = Baseline.new(threshold: 5, window_seconds: 300)

      events =
        for i <- 1..5 do
          %{
            entity_key: "user-01@192.0.2.10",
            event_type: "authentication.failure",
            occurred_at: DateTime.add(~U[2026-11-29 12:00:00Z], i * 10, :second)
          }
        end

      {updated, alerts} =
        Enum.reduce(events, {baseline, []}, fn event, {bl, acc} ->
          case Baseline.record(bl, event) do
            {:alert, new_bl, alert} -> {new_bl, [alert | acc]}
            {:ok, new_bl} -> {new_bl, acc}
          end
        end)

      assert length(alerts) == 1
      assert hd(alerts).entity_key == "user-01@192.0.2.10"
      assert updated != nil
    end

    test "does not alert below threshold" do
      baseline = Baseline.new(threshold: 5, window_seconds: 300)

      events =
        for i <- 1..4 do
          %{
            entity_key: "user-01@192.0.2.10",
            occurred_at: DateTime.add(~U[2026-11-29 12:00:00Z], i, :second)
          }
        end

      {_updated, alerts} =
        Enum.reduce(events, {baseline, []}, fn event, {bl, acc} ->
          case Baseline.record(bl, event) do
            {:alert, new_bl, alert} -> {new_bl, [alert | acc]}
            {:ok, new_bl} -> {new_bl, acc}
          end
        end)

      assert alerts == []
    end

    test "events outside window do not count toward threshold" do
      baseline = Baseline.new(threshold: 5, window_seconds: 60)

      old_events =
        for i <- 1..3 do
          %{
            entity_key: "user-01@192.0.2.10",
            occurred_at: DateTime.add(~U[2026-11-29 11:00:00Z], i, :second)
          }
        end

      recent_events =
        for i <- 1..3 do
          %{
            entity_key: "user-01@192.0.2.10",
            occurred_at: DateTime.add(~U[2026-11-29 12:00:00Z], i, :second)
          }
        end

      {_updated, alerts} =
        Enum.reduce(old_events ++ recent_events, {baseline, []}, fn event, {bl, acc} ->
          case Baseline.record(bl, event) do
            {:alert, new_bl, alert} -> {new_bl, [alert | acc]}
            {:ok, new_bl} -> {new_bl, acc}
          end
        end)

      assert alerts == []
    end
  end

  describe "TTL-based expiry" do
    test "expired entries are evicted" do
      baseline = Baseline.new(threshold: 5, window_seconds: 60, ttl_seconds: 1)
      event = %{entity_key: "user-01@192.0.2.10", occurred_at: DateTime.utc_now()}
      {:ok, baseline} = Baseline.record(baseline, event)

      Process.sleep(1100)
      cleaned = Baseline.evict_expired(baseline)
      assert Baseline.entity_count(cleaned) == 0
    end
  end

  describe "cardinality limit" do
    test "enforces max entity count" do
      baseline = Baseline.new(threshold: 5, window_seconds: 300, max_entities: 3)

      events =
        for i <- 1..5 do
          %{entity_key: "user-#{i}@192.0.2.#{i}", occurred_at: DateTime.utc_now()}
        end

      {updated, _} =
        Enum.reduce(events, {baseline, []}, fn event, {bl, acc} ->
          case Baseline.record(bl, event) do
            {:alert, new_bl, alert} -> {new_bl, [alert | acc]}
            {:ok, new_bl} -> {new_bl, acc}
            {:rejected, new_bl, _reason} -> {new_bl, acc}
          end
        end)

      assert Baseline.entity_count(updated) <= 3
    end
  end

  describe "statistics" do
    test "computes count and mean for entity" do
      baseline = Baseline.new(threshold: 100, window_seconds: 300)

      events =
        for i <- 1..10 do
          %{
            entity_key: "user-01",
            occurred_at: DateTime.add(~U[2026-11-29 12:00:00Z], i * 10, :second)
          }
        end

      {baseline, _} =
        Enum.reduce(events, {baseline, []}, fn event, {bl, acc} ->
          case Baseline.record(bl, event) do
            {:alert, new_bl, alert} -> {new_bl, [alert | acc]}
            {:ok, new_bl} -> {new_bl, acc}
          end
        end)

      stats = Baseline.stats(baseline, "user-01")
      assert stats.count == 10
    end
  end

  describe "new entity detection" do
    test "flags first-seen entity" do
      baseline = Baseline.new(threshold: 5, window_seconds: 300)
      event = %{entity_key: "never-seen-before", occurred_at: DateTime.utc_now()}

      assert {:ok, _baseline, metadata} = Baseline.record_with_meta(baseline, event)
      assert metadata.first_seen == true
    end
  end
end
