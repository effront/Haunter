defmodule HaunterApi.Controllers.AlertController do
  @moduledoc false
  alias HaunterApi.JSON
  alias HaunterApi.Plugs.Pagination

  def index(conn) do
    tenant_id = conn.assigns.tenant_id
    pagination = Pagination.parse(conn.params)

    filters = %{
      tenant_id: tenant_id,
      severity: conn.params["severity"],
      status: conn.params["status"],
      time_range: parse_time_range(conn.params)
    }

    case Haunter.Eclipse.list_alerts(filters, pagination) do
      {:ok, alerts, meta} -> JSON.paginated(conn, alerts, meta)
      {:error, reason} -> JSON.error(conn, to_string(reason), 400)
    end
  end

  def show(conn) do
    tenant_id = conn.assigns.tenant_id
    alert_id = conn.params["id"]

    case Haunter.Eclipse.get_alert(alert_id, tenant_id) do
      {:ok, alert} -> JSON.success(conn, alert)
      {:error, :not_found} -> JSON.error(conn, "alert not found", 404)
      {:error, reason} -> JSON.error(conn, to_string(reason), 400)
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
