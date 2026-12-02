defmodule Haunter.Poltergeist do
  @moduledoc false

  def list_activity(tenant_id, pagination) do
    import Ecto.Query

    query =
      Haunter.Graveyard.Event
      |> where([e], e.tenant_id == ^tenant_id and e.category == "deception")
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
end
