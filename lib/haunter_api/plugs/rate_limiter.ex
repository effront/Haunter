defmodule HaunterApi.Plugs.RateLimiter do
  @moduledoc false
  @behaviour Plug

  import Plug.Conn

  @default_limit 100
  @window_seconds 60
  @table :haunter_rate_limits

  @impl true
  def init(opts) do
    unless :ets.whereis(@table) != :undefined do
      :ets.new(@table, [:named_table, :public, :set, read_concurrency: true])
    end

    opts
  end

  @impl true
  def call(conn, _opts) do
    tenant_id = conn.assigns[:tenant_id]

    if tenant_id do
      check_rate(conn, tenant_id)
    else
      conn
    end
  end

  defp check_rate(conn, tenant_id) do
    now = System.system_time(:second)
    window_start = now - @window_seconds
    key = {tenant_id, div(now, @window_seconds)}

    count =
      case :ets.lookup(@table, key) do
        [{^key, c, ts}] when ts >= window_start ->
          :ets.update_counter(@table, key, {2, 1})
          c + 1

        _ ->
          :ets.insert(@table, {key, 1, now})
          1
      end

    limit = Application.get_env(:haunter, :rate_limit, @default_limit)

    if count > limit do
      conn
      |> put_resp_header("retry-after", to_string(@window_seconds))
      |> put_resp_content_type("application/json")
      |> send_resp(429, Jason.encode!(%{error: %{message: "rate limit exceeded", status: 429}}))
      |> halt()
    else
      conn
      |> put_resp_header("x-ratelimit-limit", to_string(limit))
      |> put_resp_header("x-ratelimit-remaining", to_string(max(0, limit - count)))
    end
  end
end
