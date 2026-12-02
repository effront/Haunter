defmodule Haunter.Phantom do
  @moduledoc false
  alias Haunter.Phantom.{Compiler, Engine, RuleStore}

  def validate_rule(definition) when is_map(definition) do
    Compiler.compile(definition)
  end

  def evaluate_event(event) do
    rules = RuleStore.get_active_rules()
    Engine.evaluate(event, rules)
  end

  def list_detections(tenant_id, pagination) do
    import Ecto.Query

    query =
      Haunter.Eclipse.Alert
      |> where([a], a.tenant_id == ^tenant_id)
      |> order_by([a], desc: a.inserted_at)
      |> limit(^(pagination.page_size + 1))

    query =
      if pagination.cursor do
        where(query, [a], a.id < ^pagination.cursor)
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
