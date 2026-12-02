defmodule Haunter.Nightmare do
  @moduledoc false
  import Ecto.Query

  def query_correlations(filters, pagination) do
    query =
      Haunter.Graveyard.Event
      |> scope_tenant(filters[:tenant_id])
      |> filter_time_range(filters[:time_range])
      |> maybe_filter_entity(filters[:entity_key])
      |> order_by([e], desc: e.occurred_at)
      |> limit(^(pagination.page_size + 1))

    query =
      if pagination.cursor do
        where(query, [e], e.id < ^pagination.cursor)
      else
        query
      end

    items = Haunter.Repo.all(query)
    meta = HaunterApi.Plugs.Pagination.build_meta(items, pagination.page_size)
    {:ok, Enum.take(items, pagination.page_size), meta}
  rescue
    e -> {:error, Exception.message(e)}
  end

  defp scope_tenant(query, nil), do: query
  defp scope_tenant(query, tid), do: where(query, [e], e.tenant_id == ^tid)

  defp filter_time_range(query, nil), do: query

  defp filter_time_range(query, %{start: s, end: e}) do
    where(query, [ev], ev.occurred_at >= ^s and ev.occurred_at <= ^e)
  end

  defp maybe_filter_entity(query, nil), do: query

  defp maybe_filter_entity(query, key) do
    where(query, [e], e.asset_id == ^key)
  end
end
