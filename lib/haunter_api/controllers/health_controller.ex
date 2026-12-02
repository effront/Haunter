defmodule HaunterApi.Controllers.HealthController do
  @moduledoc false
  import Plug.Conn
  alias HaunterApi.JSON

  def live(conn) do
    conn
    |> put_resp_content_type("application/json")
    |> send_resp(200, Jason.encode!(%{status: "ok"}))
  end

  def ready(conn) do
    checks = %{
      database: check_database(),
      pipeline: check_pipeline()
    }

    all_ok = Enum.all?(Map.values(checks), &(&1 == :ok))
    status = if all_ok, do: 200, else: 503

    JSON.success(
      conn,
      %{status: if(all_ok, do: "ready", else: "degraded"), checks: checks},
      status
    )
  end

  defp check_database do
    try do
      Haunter.Repo.query!("SELECT 1")
      :ok
    rescue
      _ -> :unavailable
    end
  end

  defp check_pipeline do
    # pipeline health will be wired when Broadway is running
    :ok
  end
end
