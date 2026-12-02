defmodule Haunter.Graveyard do
  import Ecto.Query

  alias Haunter.Repo
  alias Haunter.Graveyard.{Event, InboxItem, AuditEntry}

  def insert_event(attrs) do
    %Event{}
    |> Event.changeset(attrs)
    |> Repo.insert(on_conflict: :nothing, conflict_target: :event_id)
  end

  def get_event(id), do: Repo.get(Event, id)

  def get_event_by_event_id(event_id) do
    Repo.get_by(Event, event_id: event_id)
  end

  def query_events(filters \\ %{}) do
    Event
    |> apply_event_filters(filters)
    |> apply_pagination(filters)
    |> Repo.all()
  end

  def list_events(filters, pagination) do
    query =
      Event
      |> apply_event_filters(filters)
      |> order_by([e], desc: e.occurred_at)
      |> limit(^(pagination.page_size + 1))

    query =
      if pagination.cursor do
        where(query, [e], e.id < ^pagination.cursor)
      else
        query
      end

    items = Repo.all(query)
    meta = HaunterApi.Plugs.Pagination.build_meta(items, pagination.page_size)
    {:ok, Enum.take(items, pagination.page_size), meta}
  rescue
    e -> {:error, Exception.message(e)}
  end

  def ingest_batch(events, tenant_id) when is_list(events) do
    ensure_assets(events, tenant_id)

    {accepted, rejected} =
      Enum.reduce(events, {0, 0}, fn event_data, {acc_ok, acc_err} ->
        attrs = Map.put(event_data, "tenant_id", tenant_id)

        case insert_event(attrs) do
          {:ok, _} -> {acc_ok + 1, acc_err}
          {:error, _} -> {acc_ok, acc_err + 1}
        end
      end)

    {:ok, %{accepted: accepted, rejected: rejected}}
  end

  defp ensure_assets(events, tenant_id) do
    now = DateTime.utc_now()

    events
    |> Enum.map(&(&1["asset_id"] || &1[:asset_id]))
    |> Enum.reject(&is_nil/1)
    |> Enum.uniq()
    |> Enum.each(fn asset_id ->
      Repo.insert(
        %Haunter.Oracle.Asset{
          id: asset_id,
          tenant_id: tenant_id,
          first_seen: now,
          last_seen: now
        },
        on_conflict: {:replace, [:last_seen]},
        conflict_target: :id
      )
    end)
  end

  def count_events(filters \\ %{}) do
    Event
    |> apply_event_filters(filters)
    |> Repo.aggregate(:count)
  end

  defp apply_event_filters(query, filters) do
    query
    |> filter_by(:tenant_id, filters[:tenant_id])
    |> filter_by(:source_id, filters[:source_id])
    |> filter_by(:event_type, filters[:event_type])
    |> filter_by(:category, filters[:category])
    |> filter_by(:asset_id, filters[:asset_id])
    |> filter_time_range(filters[:time_range])
  end

  defp filter_by(query, _field, nil), do: query
  defp filter_by(query, field, value), do: where(query, [e], field(e, ^field) == ^value)

  defp filter_time_range(query, nil), do: query

  defp filter_time_range(query, %{start: start_time, end: end_time}) do
    query
    |> where([e], e.occurred_at >= ^start_time)
    |> where([e], e.occurred_at <= ^end_time)
  end

  defp apply_pagination(query, filters) do
    limit = min(filters[:limit] || 100, 1000)
    offset = filters[:offset] || 0

    query
    |> order_by([e], desc: e.occurred_at)
    |> limit(^limit)
    |> offset(^offset)
  end

  # -- Inbox --

  def insert_inbox_item(attrs) do
    %InboxItem{}
    |> InboxItem.changeset(attrs)
    |> Repo.insert()
  end

  def claim_inbox_batch(batch_size, lease_owner) do
    now = DateTime.utc_now()
    lease_duration = 60
    lease_expires = DateTime.add(now, lease_duration, :second)

    claimable_ids =
      InboxItem
      |> where([i], i.status == "pending")
      |> or_where([i], i.status == "processing" and i.lease_expires_at < ^now)
      |> where([i], i.attempts < i.max_attempts)
      |> order_by([i], asc: i.inserted_at)
      |> limit(^batch_size)
      |> lock("FOR UPDATE SKIP LOCKED")
      |> select([i], i.id)
      |> Repo.all()

    if claimable_ids == [] do
      {:ok, {0, []}}
    else
      {count, _} =
        InboxItem
        |> where([i], i.id in ^claimable_ids)
        |> Repo.update_all(
          set: [
            status: "processing",
            lease_owner: lease_owner,
            lease_expires_at: lease_expires,
            updated_at: now
          ],
          inc: [attempts: 1]
        )

      items = Repo.all(from(i in InboxItem, where: i.id in ^claimable_ids))
      {:ok, {count, items}}
    end
  end

  def complete_inbox_item(%InboxItem{} = item) do
    item
    |> InboxItem.changeset(%{status: "completed", lease_owner: nil, lease_expires_at: nil})
    |> Repo.update()
  end

  def fail_inbox_item(%InboxItem{} = item, reason) do
    new_status =
      if item.attempts >= item.max_attempts,
        do: "quarantine",
        else: "failed"

    item
    |> InboxItem.changeset(%{
      status: new_status,
      error_reason: reason,
      lease_owner: nil,
      lease_expires_at: nil
    })
    |> Repo.update()
  end

  # -- Audit --

  def insert_audit_entry(attrs) do
    %AuditEntry{}
    |> AuditEntry.changeset(attrs)
    |> Repo.insert()
  end

  def query_audit_entries(filters \\ %{}) do
    AuditEntry
    |> filter_by(:tenant_id, filters[:tenant_id])
    |> filter_by(:entity_type, filters[:entity_type])
    |> filter_by(:entity_id, filters[:entity_id])
    |> apply_pagination(filters)
    |> Repo.all()
  end
end
