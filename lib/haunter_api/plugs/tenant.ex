defmodule HaunterApi.Plugs.Tenant do
  @moduledoc false
  @behaviour Plug

  import Plug.Conn

  @health_paths ["/health/live", "/health/ready"]

  @impl true
  def init(opts), do: opts

  @impl true
  def call(%Plug.Conn{request_path: path} = conn, _opts) when path in @health_paths do
    conn
  end

  def call(conn, _opts) do
    case conn.assigns[:tenant_id] do
      nil ->
        conn
        |> put_resp_content_type("application/json")
        |> send_resp(
          403,
          Jason.encode!(%{error: %{message: "tenant context required", status: 403}})
        )
        |> halt()

      tenant_id ->
        reject_tenant_param_override(conn, tenant_id)
    end
  end

  defp reject_tenant_param_override(conn, session_tenant) do
    query_tenant = conn.params["tenant_id"] || conn.params["tenant"]

    if query_tenant && query_tenant != session_tenant do
      conn
      |> put_resp_content_type("application/json")
      |> send_resp(
        403,
        Jason.encode!(%{error: %{message: "cross-tenant access denied", status: 403}})
      )
      |> halt()
    else
      conn
    end
  end
end
