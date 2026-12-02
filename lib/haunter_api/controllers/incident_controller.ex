defmodule HaunterApi.Controllers.IncidentController do
  @moduledoc false
  alias HaunterApi.JSON
  alias HaunterApi.Plugs.Pagination

  def index(conn) do
    tenant_id = conn.assigns.tenant_id
    pagination = Pagination.parse(conn.params)

    filters = %{
      tenant_id: tenant_id,
      status: conn.params["status"],
      priority: conn.params["priority"],
      assignee: conn.params["assignee"]
    }

    case Haunter.Eclipse.list_incidents(filters, pagination) do
      {:ok, incidents, meta} -> JSON.paginated(conn, incidents, meta)
      {:error, reason} -> JSON.error(conn, to_string(reason), 400)
    end
  end

  def update(conn) do
    tenant_id = conn.assigns.tenant_id
    incident_id = conn.params["id"]
    actor = conn.assigns.current_identity
    roles = conn.assigns.roles

    unless "analyst" in roles or "administrator" in roles do
      JSON.error(conn, "insufficient permissions", 403)
    else
      body = conn.body_params

      attrs =
        body
        |> Map.take(["assignee", "priority", "title", "notes"])
        |> then(fn m ->
          case body["status"] do
            nil -> m
            status -> Map.put(m, "state", status)
          end
        end)

      case Haunter.Eclipse.update_incident(incident_id, attrs, actor, tenant_id) do
        {:ok, incident} -> JSON.success(conn, incident)
        {:error, :not_found} -> JSON.error(conn, "incident not found", 404)
        {:error, :invalid_transition} -> JSON.error(conn, "invalid state transition", 422)
        {:error, reason} -> JSON.error(conn, to_string(reason), 400)
      end
    end
  end
end
