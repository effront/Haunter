defmodule HaunterApi.Plugs.Auth do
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
    with {:ok, token} <- extract_bearer(conn),
         {:ok, identity} <- validate_token(token) do
      conn
      |> assign(:current_identity, identity)
      |> assign(:tenant_id, identity.tenant_id)
      |> assign(:roles, identity.roles)
      |> assign(:permissions, identity.permissions)
    else
      {:error, reason} ->
        conn
        |> put_resp_content_type("application/json")
        |> send_resp(401, Jason.encode!(%{error: %{message: reason, status: 401}}))
        |> halt()
    end
  end

  defp extract_bearer(conn) do
    case get_req_header(conn, "authorization") do
      ["Bearer " <> token] when byte_size(token) > 0 -> {:ok, token}
      _ -> {:error, "missing or invalid Authorization header"}
    end
  end

  defp validate_token(token) do
    configured = api_keys()

    case Map.get(configured, token) do
      nil ->
        {:error, "invalid API key"}

      identity when is_map(identity) ->
        {:ok,
         %{
           tenant_id: Map.fetch!(identity, :tenant_id),
           roles: Map.get(identity, :roles, ["viewer"]),
           permissions: Map.get(identity, :permissions, []),
           service: Map.get(identity, :service, false)
         }}
    end
  end

  # --- Functional API for unit testing ---

  def authenticate(%{req_headers: headers}) do
    case List.keyfind(headers, "authorization", 0) do
      {"authorization", "Bearer " <> token} when byte_size(token) > 0 ->
        validate_token_for_auth(token)

      _ ->
        {:error, :unauthorized}
    end
  end

  def authenticate(_), do: {:error, :unauthorized}

  defp validate_token_for_auth(token) do
    configured = api_keys()

    case Map.get(configured, token) do
      nil ->
        {:error, :unauthorized}

      identity when is_map(identity) ->
        {:ok,
         %{
           tenant_id: Map.fetch!(identity, :tenant_id),
           roles: Map.get(identity, :roles, ["viewer"]),
           permissions: Map.get(identity, :permissions, []),
           session_id: "sess-#{token}"
         }}
    end
  end

  def authorize(session, permission) do
    if permission in Map.get(session, :permissions, []) do
      :ok
    else
      {:error, :forbidden}
    end
  end

  def authorize(session, permission, opts) do
    tenant = Keyword.get(opts, :tenant_id)

    cond do
      tenant != nil and tenant != session.tenant_id ->
        {:error, :forbidden}

      permission in Map.get(session, :permissions, []) ->
        :ok

      true ->
        {:error, :forbidden}
    end
  end

  @rate_limit_per_window 100

  def check_rate_limit(%{session_id: session_id}) do
    key = {:rate_limit, session_id}

    count =
      case Process.get(key) do
        nil -> 0
        n -> n
      end

    if count >= @rate_limit_per_window do
      {:error, :rate_limited}
    else
      Process.put(key, count + 1)
      :ok
    end
  end

  def check_rate_limit(_), do: :ok

  defp api_keys do
    Application.get_env(:haunter, :api_keys, %{})
  end
end
