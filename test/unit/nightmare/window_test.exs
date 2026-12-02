defmodule Haunter.Nightmare.WindowTest do
  use ExUnit.Case, async: true

  alias Haunter.Nightmare.Window

  @base_time ~U[2026-11-29 12:00:00Z]

  describe "grouping" do
    test "events within window are grouped together" do
      window = Window.new(window_seconds: 300, lateness_seconds: 60)

      events =
        for i <- 1..5 do
          %{group_key: "host-01", occurred_at: DateTime.add(@base_time, i * 10, :second)}
        end

      {window, _} =
        Enum.reduce(events, {window, []}, fn event, {w, acc} ->
          {updated, emissions} = Window.add(w, event)
          {updated, acc ++ emissions}
        end)

      groups = Window.peek_groups(window)
      assert Map.has_key?(groups, "host-01")
      assert length(groups["host-01"]) == 5
    end

    test "events in different groups stay separate" do
      window = Window.new(window_seconds: 300, lateness_seconds: 60)

      events = [
        %{group_key: "host-01", occurred_at: @base_time},
        %{group_key: "host-02", occurred_at: @base_time},
        %{group_key: "host-01", occurred_at: DateTime.add(@base_time, 10, :second)}
      ]

      {window, _} =
        Enum.reduce(events, {window, []}, fn event, {w, acc} ->
          {updated, emissions} = Window.add(w, event)
          {updated, acc ++ emissions}
        end)

      groups = Window.peek_groups(window)
      assert length(groups["host-01"]) == 2
      assert length(groups["host-02"]) == 1
    end
  end

  describe "late arrivals" do
    test "late arrival within allowed lateness is accepted" do
      window = Window.new(window_seconds: 300, lateness_seconds: 60)

      {window, _} = Window.add(window, %{group_key: "host-01", occurred_at: @base_time})

      late_event = %{
        group_key: "host-01",
        occurred_at: DateTime.add(@base_time, -30, :second)
      }

      {_window, emissions} = Window.add(window, late_event)
      assert Enum.all?(emissions, fn e -> e != {:rejected, :too_late} end)
    end

    test "late arrival outside watermark is rejected" do
      window = Window.new(window_seconds: 300, lateness_seconds: 60)
      now = DateTime.add(@base_time, 600, :second)

      {window, _} = Window.add(window, %{group_key: "host-01", occurred_at: now})

      very_late = %{
        group_key: "host-01",
        occurred_at: DateTime.add(@base_time, -120, :second)
      }

      {_window, emissions} = Window.add(window, very_late)
      assert {:rejected, :too_late} in emissions or emissions == [{:late, very_late}]
    end
  end

  describe "eviction" do
    test "expired windows are evicted" do
      window = Window.new(window_seconds: 10, lateness_seconds: 5)

      {window, _} = Window.add(window, %{group_key: "host-01", occurred_at: @base_time})

      far_future = DateTime.add(@base_time, 300, :second)
      {window, _emitted} = Window.advance_watermark(window, far_future)

      groups = Window.peek_groups(window)
      assert groups == %{} or not Map.has_key?(groups, "host-01")
    end
  end

  describe "max keys enforcement" do
    test "respects maximum number of tracked groups" do
      window = Window.new(window_seconds: 300, lateness_seconds: 60, max_keys: 3)

      events =
        for i <- 1..5 do
          %{group_key: "host-#{String.pad_leading("#{i}", 2, "0")}", occurred_at: @base_time}
        end

      {window, _} =
        Enum.reduce(events, {window, []}, fn event, {w, acc} ->
          {updated, emissions} = Window.add(w, event)
          {updated, acc ++ emissions}
        end)

      groups = Window.peek_groups(window)
      assert map_size(groups) <= 3
    end
  end
end
