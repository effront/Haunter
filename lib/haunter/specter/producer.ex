defmodule Haunter.Specter.Producer do
  use GenStage

  import Ecto.Query

  @poll_interval_ms 1_000
  @batch_size 100
  @lease_duration_seconds 120

  defstruct [:repo, :node_id, demand: 0]

  def start_link(opts) do
    GenStage.start_link(__MODULE__, opts, name: opts[:name] || __MODULE__)
  end

  @impl true
  def init(opts) do
    repo = Keyword.get(opts, :repo, Haunter.Repo)
    node_id = Keyword.get(opts, :node_id, node_id())
    schedule_poll()
    {:producer, %__MODULE__{repo: repo, node_id: node_id}}
  end

  @impl true
  def handle_demand(incoming_demand, state) do
    new_demand = state.demand + incoming_demand
    {events, remaining} = fetch_events(state, new_demand)
    {:noreply, events, %{state | demand: remaining}}
  end

  @impl true
  def handle_info(:poll, state) do
    {events, remaining} = fetch_events(state, state.demand)
    schedule_poll()
    {:noreply, events, %{state | demand: remaining}}
  end

  defp fetch_events(%{demand: 0}, 0), do: {[], 0}

  defp fetch_events(state, demand) do
    count = min(demand, @batch_size)
    now = DateTime.utc_now()
    lease_until = DateTime.add(now, @lease_duration_seconds, :second)

    claimed =
      try do
        claim_items(state.repo, state.node_id, count, now, lease_until)
      rescue
        _ -> []
      end

    messages =
      Enum.map(claimed, fn item ->
        %Broadway.Message{
          data: item,
          acknowledger: {__MODULE__, :ack, %{repo: state.repo, item_id: item.id}}
        }
      end)

    {messages, demand - length(messages)}
  end

  defp claim_items(repo, node_id, count, now, lease_until) do
    subquery =
      from(i in "inbox_items",
        where: i.status == "pending",
        or_where: i.status == "processing" and i.lease_expires_at < ^now,
        order_by: [asc: i.inserted_at],
        limit: ^count,
        select: i.id,
        lock: "FOR UPDATE SKIP LOCKED"
      )

    {_count, items} =
      repo.update_all(
        from(i in "inbox_items",
          join: s in subquery(subquery),
          on: i.id == s.id,
          select: %{id: i.id, payload: i.payload, source_id: i.source_id}
        ),
        set: [
          status: "processing",
          lease_owner: node_id,
          lease_expires_at: lease_until,
          updated_at: now
        ]
      )

    items
  end

  def ack(:ack, successful, failed) do
    for %{acknowledger: {_, _, %{repo: repo, item_id: id}}} <- successful do
      complete_item(repo, id)
    end

    for %{acknowledger: {_, _, %{repo: repo, item_id: id}}} <- failed do
      fail_item(repo, id)
    end

    :ok
  end

  defp complete_item(repo, id) do
    now = DateTime.utc_now()

    repo.update_all(
      from(i in "inbox_items", where: i.id == ^id),
      set: [status: "completed", updated_at: now]
    )
  end

  defp fail_item(repo, id) do
    now = DateTime.utc_now()

    repo.query!(
      """
      UPDATE inbox_items
      SET status = CASE WHEN attempts >= 3 THEN 'quarantine' ELSE 'pending' END,
          attempts = attempts + 1,
          lease_owner = NULL,
          lease_expires_at = NULL,
          updated_at = $2
      WHERE id = $1
      """,
      [id, now]
    )
  end

  defp schedule_poll do
    Process.send_after(self(), :poll, @poll_interval_ms)
  end

  defp node_id do
    "#{node()}_#{System.system_time(:millisecond)}"
  end
end
