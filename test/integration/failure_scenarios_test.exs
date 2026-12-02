defmodule Haunter.Integration.FailureScenariosTest do
  use Haunter.DataCase

  @moduletag :integration

  describe "database failures" do
    test "DB connection lost mid-processing: events not lost, retried" do
      events = Enum.map(1..10, fn i -> build(:event, event_id: "evt-dbfail-#{i}") end)

      {:ok, batch_id} = Haunter.Pipeline.start_batch(events, [])

      Haunter.Repo.disconnect_all()
      Process.sleep(100)

      Haunter.Repo.reconnect()
      Process.sleep(500)

      {:ok, result} = Haunter.Pipeline.check_batch(batch_id)
      assert result.events_accepted == 10 or result.status == :retrying
    end
  end

  describe "worker failures" do
    test "worker crash: supervisor restarts, processing resumes" do
      events = Enum.map(1..50, fn i -> build(:event, event_id: "evt-wkr-#{i}") end)

      {:ok, _} = Haunter.Pipeline.process_batch(Enum.take(events, 25), [])

      pipeline_pid = Process.whereis(Haunter.PipelineSupervisor)
      assert pipeline_pid != nil

      worker_pids =
        Supervisor.which_children(pipeline_pid)
        |> Enum.filter(fn {_, pid, _, _} -> is_pid(pid) end)
        |> Enum.map(fn {_, pid, _, _} -> pid end)

      if length(worker_pids) > 0 do
        Process.exit(hd(worker_pids), :kill)
        Process.sleep(500)
        new_pid = Process.whereis(Haunter.PipelineSupervisor)
        assert new_pid != nil
      end

      {:ok, result} = Haunter.Pipeline.process_batch(Enum.drop(events, 25), [])
      assert result.events_accepted == 25
    end

    test "duplicate delivery after crash: dedup prevents duplicates" do
      event = build(:event, event_id: "evt-dedup-crash", source_event_id: "src-dedup-crash")

      {:ok, r1} = Haunter.Pipeline.process_batch([event], [])
      assert r1.events_accepted == 1

      {:ok, r2} = Haunter.Pipeline.process_batch([event], [])
      assert r2.events_accepted == 0
      assert r2.events_deduplicated == 1
    end
  end

  describe "inbox lease management" do
    test "expired inbox lease is re-claimed by another worker" do
      events = [build(:event, event_id: "evt-lease-001")]
      {:ok, _} = Haunter.Graveyard.Inbox.enqueue(events, lease_ttl_seconds: 1)

      Process.sleep(1500)

      {:ok, claimed} = Haunter.Graveyard.Inbox.claim_batch(10)
      assert length(claimed) >= 1
    end
  end

  describe "oversized batch handling" do
    test "oversized batch: partial processing with errors reported" do
      valid_events = Enum.map(1..5, fn i -> build(:event, event_id: "evt-valid-#{i}") end)
      oversized = build(:event, attributes: %{"data" => String.duplicate("x", 2_000_000)})
      events = valid_events ++ [oversized]

      {:ok, result} = Haunter.Pipeline.process_batch(events, [])
      assert result.events_accepted == 5
      assert result.events_rejected == 1
    end
  end

  describe "malformed checkpoint recovery" do
    test "malformed checkpoint: graceful recovery to start" do
      bad_checkpoint = %{last_offset: -1, source_id: "broken"}
      {:ok, result} = Haunter.Pipeline.resume_from_checkpoint(bad_checkpoint, [build(:event)], [])
      assert result.events_accepted == 1
    end
  end

  describe "concurrent operations" do
    test "concurrent imports on same source: no data corruption" do
      findings = anarcry_findings_json()

      tasks =
        for _i <- 1..5 do
          Task.async(fn ->
            Haunter.Integrations.AnarcryAdapter.import(findings, tenant_id: "test-tenant")
          end)
        end

      results = Task.await_many(tasks, 10_000)

      total_created =
        Enum.sum(
          Enum.map(results, fn
            {:ok, r} -> r.findings_created
            _ -> 0
          end)
        )

      assert total_created == 5
    end
  end

  describe "rule reload failure" do
    test "failed rule reload keeps last valid rule set" do
      valid_rules = [build(:rule)]
      {:ok, _} = Haunter.Phantom.RuleStore.load(valid_rules)

      invalid_rules = [%{invalid: true}]
      result = Haunter.Phantom.RuleStore.load(invalid_rules)
      assert result == {:error, :invalid_rules}

      current = Haunter.Phantom.RuleStore.current_rules()
      assert length(current) == 1
      assert hd(current).id == hd(valid_rules).id
    end
  end
end
