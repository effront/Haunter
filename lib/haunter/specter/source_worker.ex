defmodule Haunter.Specter.SourceWorker do
  use GenServer

  @checkpoint_interval_ms 5_000
  @poll_interval_ms 2_000

  defstruct [:source_id, :adapter, :config, :checkpoint, :repo, :running]

  def start_link(opts) do
    name = Keyword.get(opts, :name, via_name(Keyword.fetch!(opts, :source_id)))
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  def status(source_id) do
    GenServer.call(via_name(source_id), :status)
  end

  @impl true
  def init(opts) do
    source_id = Keyword.fetch!(opts, :source_id)
    adapter = Keyword.fetch!(opts, :adapter)
    config = Keyword.fetch!(opts, :config)
    repo = Keyword.get(opts, :repo, Haunter.Repo)

    state = %__MODULE__{
      source_id: source_id,
      adapter: adapter,
      config: config,
      checkpoint: load_checkpoint(repo, source_id),
      repo: repo,
      running: true
    }

    :telemetry.execute([:haunter, :specter, :source_started], %{}, %{source_id: source_id})
    schedule_poll()
    {:ok, state}
  end

  @impl true
  def handle_info(:poll, %{running: false} = state), do: {:noreply, state}

  def handle_info(:poll, state) do
    case state.adapter.read_events(state.config, state.checkpoint) do
      {:ok, [], _checkpoint} ->
        schedule_poll()
        {:noreply, state}

      {:ok, events, new_checkpoint} ->
        enqueue_events(state.repo, state.source_id, events)

        :telemetry.execute(
          [:haunter, :specter, :events_ingested],
          %{count: length(events)},
          %{source_id: state.source_id}
        )

        new_state = %{state | checkpoint: new_checkpoint}
        maybe_persist_checkpoint(new_state)
        schedule_poll()
        {:noreply, new_state}

      {:error, reason} ->
        :telemetry.execute(
          [:haunter, :specter, :source_error],
          %{count: 1},
          %{source_id: state.source_id, reason: reason}
        )

        schedule_poll()
        {:noreply, state}
    end
  end

  def handle_info(:persist_checkpoint, state) do
    persist_checkpoint(state.repo, state.source_id, state.checkpoint)
    {:noreply, state}
  end

  @impl true
  def handle_call(:status, _from, state) do
    {:reply,
     %{
       source_id: state.source_id,
       adapter: state.adapter,
       checkpoint: state.checkpoint,
       running: state.running
     }, state}
  end

  defp enqueue_events(repo, source_id, events) do
    now = DateTime.utc_now()

    rows =
      Enum.map(events, fn event ->
        %{
          id: Ecto.UUID.generate(),
          source_id: source_id,
          payload: Jason.encode!(event),
          status: "pending",
          attempts: 0,
          inserted_at: now,
          updated_at: now
        }
      end)

    if rows != [] do
      repo.insert_all("inbox_items", rows)
    end
  end

  defp load_checkpoint(repo, source_id) do
    try do
      import Ecto.Query

      repo.one(
        from(c in "source_checkpoints",
          where: c.source_id == ^source_id,
          select: c.checkpoint_data
        )
      )
      |> case do
        nil -> nil
        data when is_binary(data) -> Jason.decode!(data)
        data -> data
      end
    rescue
      _ -> nil
    end
  end

  defp maybe_persist_checkpoint(state) do
    Process.send_after(self(), :persist_checkpoint, @checkpoint_interval_ms)
    state
  end

  defp persist_checkpoint(repo, source_id, checkpoint) do
    now = DateTime.utc_now()
    data = Jason.encode!(checkpoint || %{})

    repo.query(
      """
      INSERT INTO source_checkpoints (id, source_id, checkpoint_data, inserted_at, updated_at)
      VALUES ($1, $2, $3, $4, $5)
      ON CONFLICT (source_id) DO UPDATE SET checkpoint_data = $3, updated_at = $5
      """,
      [Ecto.UUID.generate(), source_id, data, now, now]
    )
  rescue
    _ -> :ok
  end

  defp schedule_poll do
    Process.send_after(self(), :poll, @poll_interval_ms)
  end

  defp via_name(source_id) do
    {:via, Registry, {Haunter.Registry, {:source_worker, source_id}}}
  end
end
