defmodule HaunterApi.Controllers.ReplayController do
  @moduledoc false
  alias HaunterApi.JSON

  def create(conn) do
    tenant_id = conn.assigns.tenant_id

    with %{"from" => from_str, "to" => to_str} <- conn.body_params,
         {:ok, from, _} <- DateTime.from_iso8601(from_str),
         {:ok, to, _} <- DateTime.from_iso8601(to_str) do
      attrs = %{
        tenant_id: tenant_id,
        from: from,
        to: to,
        ruleset: conn.body_params["ruleset"] || "active",
        source_filter: conn.body_params["source"]
      }

      case Haunter.Revenant.create_replay(attrs) do
        {:ok, replay} -> JSON.success(conn, replay, 202)
        {:error, reason} -> JSON.error(conn, to_string(reason), 422)
      end
    else
      _ -> JSON.error(conn, "required: 'from' and 'to' ISO8601 timestamps", 400)
    end
  end

  def show(conn) do
    tenant_id = conn.assigns.tenant_id
    replay_id = conn.params["id"]

    case Haunter.Revenant.get_replay(replay_id, tenant_id) do
      {:ok, replay} -> JSON.success(conn, replay)
      {:error, :not_found} -> JSON.error(conn, "replay not found", 404)
    end
  end
end
