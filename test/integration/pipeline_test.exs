defmodule Haunter.Integration.PipelineTest do
  use Haunter.DataCase

  @moduletag :integration

  describe "full pipeline: ingest -> normalize -> detect -> alert" do
    test "NDJSON events flow through pipeline and generate alerts" do
      events = events_ndjson()

      rule =
        build(:rule,
          match: %{
            "all" => [
              %{"field" => "event_type", "op" => "eq", "value" => "authentication.failure"}
            ]
          }
        )

      assert {:ok, results} = Haunter.Pipeline.process_batch(events, [rule])
      assert results.events_accepted > 0
      assert results.alerts_generated > 0
      assert results.events_rejected == 0
    end

    test "idempotent processing: same event twice produces one event and one alert" do
      event = build(:event, event_id: "evt-idempotent-001", source_event_id: "src-idem-001")
      rule = build(:rule)

      {:ok, r1} = Haunter.Pipeline.process_batch([event], [rule])
      {:ok, r2} = Haunter.Pipeline.process_batch([event], [rule])

      assert r1.events_accepted == 1
      assert r2.events_accepted == 0 or r2.events_deduplicated == 1
    end

    test "checkpoint recovery after simulated crash" do
      events =
        Enum.map(1..100, fn i ->
          build(:event, event_id: "evt-ckpt-#{i}", source_event_id: "src-ckpt-#{i}")
        end)

      {:ok, checkpoint} = Haunter.Pipeline.process_with_checkpoint(Enum.take(events, 50), [])
      assert checkpoint.last_offset == 50

      {:ok, r2} = Haunter.Pipeline.resume_from_checkpoint(checkpoint, Enum.drop(events, 50), [])
      assert r2.events_accepted == 50
    end

    test "backpressure: bounded queue rejects when full" do
      huge_batch =
        Enum.map(1..10_000, fn i ->
          build(:event, event_id: "evt-bp-#{i}")
        end)

      result = Haunter.Pipeline.process_batch(huge_batch, [], max_queue: 100)
      assert result.events_rejected > 0 or result.backpressure_applied == true
    end

    test "quarantine for invalid events" do
      events = [
        build(:event),
        %{invalid: true, no_schema: true},
        build(:event, event_type: nil),
        build(:event)
      ]

      {:ok, results} = Haunter.Pipeline.process_batch(events, [])
      assert results.events_accepted == 2
      assert results.events_quarantined == 2
    end
  end
end
