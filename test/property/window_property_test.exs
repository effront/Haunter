defmodule Haunter.Property.WindowPropertyTest do
  use ExUnit.Case, async: true
  use ExUnitProperties

  alias Haunter.Nightmare.Window

  @moduletag :property

  @base_time ~U[2026-11-29 12:00:00Z]

  property "random timestamps within window are grouped correctly" do
    check all(offset <- integer(0..299)) do
      window = Window.new(window_seconds: 300, lateness_seconds: 60, max_keys: 1000)
      ts = DateTime.add(@base_time, offset, :second)
      event = %{group_key: "host-prop", occurred_at: ts}

      {window, _emissions} = Window.add(window, event)
      groups = Window.peek_groups(window)
      assert Map.has_key?(groups, "host-prop")
    end
  end

  property "state never exceeds max_keys" do
    check all(num_keys <- integer(1..50)) do
      max = 10
      window = Window.new(window_seconds: 300, lateness_seconds: 60, max_keys: max)

      {window, _} =
        Enum.reduce(1..num_keys, {window, []}, fn i, {w, acc} ->
          event = %{group_key: "host-#{i}", occurred_at: @base_time}
          {updated, emissions} = Window.add(w, event)
          {updated, acc ++ emissions}
        end)

      groups = Window.peek_groups(window)
      assert map_size(groups) <= max
    end
  end

  property "expired windows are always evicted after advancement" do
    check all(
            window_seconds <- integer(1..10),
            advance <- integer(100..1000)
          ) do
      window = Window.new(window_seconds: window_seconds, lateness_seconds: 0, max_keys: 1000)

      event = %{group_key: "host-evict", occurred_at: @base_time}
      {window, _} = Window.add(window, event)

      far_future = DateTime.add(@base_time, advance, :second)
      {window, _} = Window.advance_watermark(window, far_future)

      groups = Window.peek_groups(window)
      assert not Map.has_key?(groups, "host-evict") or groups == %{}
    end
  end
end
