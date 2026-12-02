defmodule Haunter.ApiCase do
  @moduledoc false
  use ExUnit.CaseTemplate

  using do
    quote do
      use Plug.Test
      alias Haunter.Repo
      import Haunter.Factory
      import Haunter.Fixtures

      @valid_api_key "test-api-key-valid"
      @invalid_api_key "test-api-key-invalid"
      @tenant_id "test-tenant"
      @other_tenant_id "other-tenant"

      defp auth_header(key \\ @valid_api_key), do: {"authorization", "Bearer #{key}"}

      defp json_get(path, headers \\ []) do
        :get
        |> conn(path)
        |> put_req_header("content-type", "application/json")
        |> put_headers(headers)
        |> HaunterApi.Router.call(HaunterApi.Router.init([]))
      end

      defp json_post(path, body, headers \\ []) do
        :post
        |> conn(path, Jason.encode!(body))
        |> put_req_header("content-type", "application/json")
        |> put_headers(headers)
        |> HaunterApi.Router.call(HaunterApi.Router.init([]))
      end

      defp json_patch(path, body, headers \\ []) do
        :patch
        |> conn(path, Jason.encode!(body))
        |> put_req_header("content-type", "application/json")
        |> put_headers(headers)
        |> HaunterApi.Router.call(HaunterApi.Router.init([]))
      end

      defp put_headers(conn, headers) do
        Enum.reduce(headers, conn, fn {key, val}, acc ->
          put_req_header(acc, key, val)
        end)
      end

      defp json_response(conn) do
        conn.resp_body |> Jason.decode!()
      end
    end
  end

  setup tags do
    pid = Ecto.Adapters.SQL.Sandbox.start_owner!(Haunter.Repo, shared: not tags[:async])
    on_exit(fn -> Ecto.Adapters.SQL.Sandbox.stop_owner(pid) end)
    :ok
  end
end
