defmodule Haunter.Nightmare.CorrelatorTest do
  use ExUnit.Case, async: true

  alias Haunter.Nightmare.Correlator

  @base_time ~U[2026-11-29 12:00:00Z]

  describe "threshold correlation" do
    test "fires when count_gte threshold reached within window" do
      rule = %{
        group_by: ["asset_id", "network.source_ip"],
        window_seconds: 300,
        count_gte: 5
      }

      correlator = Correlator.new(rule)

      events =
        for i <- 1..5 do
          %{
            event_id: "evt-#{i}",
            asset_id: "asset-01",
            network: %{"source_ip" => "192.0.2.10"},
            occurred_at: DateTime.add(@base_time, i * 10, :second)
          }
        end

      {_correlator, incidents} =
        Enum.reduce(events, {correlator, []}, fn event, {c, acc} ->
          case Correlator.process(c, event) do
            {:incident, new_c, incident} -> {new_c, [incident | acc]}
            {:ok, new_c} -> {new_c, acc}
          end
        end)

      assert length(incidents) == 1
      assert hd(incidents).event_count >= 5
    end

    test "unrelated entities remain separate" do
      rule = %{group_by: ["asset_id"], window_seconds: 300, count_gte: 3}
      correlator = Correlator.new(rule)

      events = [
        %{event_id: "e1", asset_id: "asset-01", occurred_at: @base_time},
        %{event_id: "e2", asset_id: "asset-02", occurred_at: @base_time},
        %{
          event_id: "e3",
          asset_id: "asset-01",
          occurred_at: DateTime.add(@base_time, 10, :second)
        },
        %{
          event_id: "e4",
          asset_id: "asset-02",
          occurred_at: DateTime.add(@base_time, 10, :second)
        },
        %{
          event_id: "e5",
          asset_id: "asset-01",
          occurred_at: DateTime.add(@base_time, 20, :second)
        }
      ]

      {_correlator, incidents} =
        Enum.reduce(events, {correlator, []}, fn event, {c, acc} ->
          case Correlator.process(c, event) do
            {:incident, new_c, incident} -> {new_c, [incident | acc]}
            {:ok, new_c} -> {new_c, acc}
          end
        end)

      assert length(incidents) == 1
      incident = hd(incidents)
      assert incident.group_key =~ "asset-01"
    end

    test "out-of-order events are handled correctly" do
      rule = %{group_by: ["asset_id"], window_seconds: 300, count_gte: 3}
      correlator = Correlator.new(rule)

      events = [
        %{
          event_id: "e3",
          asset_id: "asset-01",
          occurred_at: DateTime.add(@base_time, 20, :second)
        },
        %{event_id: "e1", asset_id: "asset-01", occurred_at: @base_time},
        %{
          event_id: "e2",
          asset_id: "asset-01",
          occurred_at: DateTime.add(@base_time, 10, :second)
        }
      ]

      {_correlator, incidents} =
        Enum.reduce(events, {correlator, []}, fn event, {c, acc} ->
          case Correlator.process(c, event) do
            {:incident, new_c, incident} -> {new_c, [incident | acc]}
            {:ok, new_c} -> {new_c, acc}
          end
        end)

      assert length(incidents) == 1
    end

    test "duplicate events do not double-count" do
      rule = %{group_by: ["asset_id"], window_seconds: 300, count_gte: 3}
      correlator = Correlator.new(rule)

      event = %{event_id: "e1", asset_id: "asset-01", occurred_at: @base_time}

      {correlator, _} =
        Enum.reduce(1..5, {correlator, []}, fn _i, {c, acc} ->
          case Correlator.process(c, event) do
            {:incident, new_c, incident} -> {new_c, [incident | acc]}
            {:ok, new_c} -> {new_c, acc}
          end
        end)

      assert Correlator.event_count(correlator, "asset-01") == 1
    end

    test "state is bounded by TTL" do
      rule = %{group_by: ["asset_id"], window_seconds: 1, count_gte: 100}
      correlator = Correlator.new(rule)

      event = %{event_id: "e1", asset_id: "asset-01", occurred_at: @base_time}
      {:ok, correlator} = Correlator.process(correlator, event)

      far_future = DateTime.add(@base_time, 3600, :second)
      correlator = Correlator.evict_expired(correlator, far_future)

      assert Correlator.group_count(correlator) == 0
    end
  end

  describe "group by composite keys" do
    test "groups by multiple fields" do
      rule = %{group_by: ["asset_id", "network.source_ip"], window_seconds: 300, count_gte: 2}
      correlator = Correlator.new(rule)

      events = [
        %{
          event_id: "e1",
          asset_id: "a1",
          network: %{"source_ip" => "10.0.0.1"},
          occurred_at: @base_time
        },
        %{
          event_id: "e2",
          asset_id: "a1",
          network: %{"source_ip" => "10.0.0.2"},
          occurred_at: @base_time
        },
        %{
          event_id: "e3",
          asset_id: "a1",
          network: %{"source_ip" => "10.0.0.1"},
          occurred_at: DateTime.add(@base_time, 10, :second)
        }
      ]

      {_correlator, incidents} =
        Enum.reduce(events, {correlator, []}, fn event, {c, acc} ->
          case Correlator.process(c, event) do
            {:incident, new_c, incident} -> {new_c, [incident | acc]}
            {:ok, new_c} -> {new_c, acc}
          end
        end)

      assert length(incidents) == 1
      assert hd(incidents).group_key =~ "10.0.0.1"
    end

    test "missing group_by field results in separate bucket, not crash" do
      rule = %{group_by: ["asset_id", "nonexistent"], window_seconds: 300, count_gte: 2}
      correlator = Correlator.new(rule)

      event = %{event_id: "e1", asset_id: "a1", occurred_at: @base_time}
      assert {:ok, _correlator} = Correlator.process(correlator, event)
    end
  end
end
