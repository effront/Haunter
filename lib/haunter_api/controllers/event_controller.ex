defmodule HaunterApi.Controllers.EventController do
  @moduledoc false
  alias HaunterApi.JSON
  alias HaunterApi.Plugs.Pagination

  @max_batch_size 500

  def index(conn) do
    tenant_id = conn.assigns.tenant_id
    pagination = Pagination.parse(conn.params)

    filters = %{
      tenant_id: tenant_id,
      source_id: conn.params["source"],
      event_type: conn.params["type"],
      asset_id: conn.params["asset_id"],
      time_range: parse_time_range(conn.params)
    }

    case Haunter.Graveyard.list_events(filters, pagination) do
      {:ok, events, meta} ->
        JSON.paginated(conn, events, meta)

      {:error, reason} ->
        JSON.error(conn, to_string(reason), 400)
    end
  end

  def create(conn) do
    tenant_id = conn.assigns.tenant_id

    with {:ok, events} when is_list(events) <- validate_batch(conn.body_params),
         :ok <- check_batch_size(events) do
      {:ok, %{accepted: accepted, rejected: rejected}} =
        Haunter.Graveyard.ingest_batch(events, tenant_id)

      status = if rejected > 0, do: 207, else: 201

      JSON.success(
        conn,
        %{accepted: accepted, rejected: rejected},
        status
      )
    else
      {:error, reason} ->
        JSON.error(conn, to_string(reason), 400)
    end
  end

  defp validate_batch(%{"events" => events}) when is_list(events), do: {:ok, events}
  defp validate_batch(_), do: {:error, "request body must contain an 'events' array"}

  defp check_batch_size(events) do
    if length(events) > @max_batch_size do
      {:error, "batch size #{length(events)} exceeds maximum #{@max_batch_size}"}
    else
      :ok
    end
  end

  defp parse_time_range(%{"start" => s, "end" => e}) do
    with {:ok, start_dt, _} <- DateTime.from_iso8601(s),
         {:ok, end_dt, _} <- DateTime.from_iso8601(e) do
      %{start: start_dt, end: end_dt}
    else
      _ -> nil
    end
  end

  defp parse_time_range(_), do: nil
end
