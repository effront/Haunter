defmodule HaunterApi.AuthTest do
  use ExUnit.Case, async: true

  alias HaunterApi.Plugs.Auth

  describe "authenticate/1" do
    test "valid API key returns ok with session" do
      conn = build_conn_with_auth("Bearer test-api-key-valid")
      assert {:ok, session} = Auth.authenticate(conn)
      assert session.tenant_id != nil
      assert session.roles != nil
    end

    test "invalid API key returns error 401" do
      conn = build_conn_with_auth("Bearer invalid-key-12345")
      assert {:error, :unauthorized} = Auth.authenticate(conn)
    end

    test "missing Authorization header returns error 401" do
      conn = build_conn_without_auth()
      assert {:error, :unauthorized} = Auth.authenticate(conn)
    end

    test "empty Authorization header returns error 401" do
      conn = build_conn_with_auth("")
      assert {:error, :unauthorized} = Auth.authenticate(conn)
    end

    test "malformed Authorization header (no Bearer prefix) returns error 401" do
      conn = build_conn_with_auth("token-without-bearer-prefix")
      assert {:error, :unauthorized} = Auth.authenticate(conn)
    end
  end

  describe "authorize/3" do
    test "session with required permission succeeds" do
      session = %{
        tenant_id: "t1",
        roles: ["analyst"],
        permissions: ["events:read", "alerts:read"]
      }

      assert :ok = Auth.authorize(session, "events:read")
    end

    test "session without required permission fails" do
      session = %{tenant_id: "t1", roles: ["viewer"], permissions: ["events:read"]}
      assert {:error, :forbidden} = Auth.authorize(session, "incidents:write")
    end

    test "tenant isolation: session cannot access different tenant" do
      session = %{tenant_id: "tenant-a", roles: ["analyst"], permissions: ["events:read"]}
      assert {:error, :forbidden} = Auth.authorize(session, "events:read", tenant_id: "tenant-b")
    end
  end

  describe "rate limiting" do
    test "requests within rate limit pass" do
      session = %{tenant_id: "t1", session_id: "sess-rate-test"}

      results =
        for _i <- 1..10 do
          Auth.check_rate_limit(session)
        end

      assert Enum.all?(results, fn r -> r == :ok end)
    end

    test "requests exceeding rate limit are rejected" do
      session = %{tenant_id: "t1", session_id: "sess-rate-burst"}

      results =
        for _i <- 1..1000 do
          Auth.check_rate_limit(session)
        end

      assert Enum.any?(results, fn r -> r == {:error, :rate_limited} end)
    end
  end

  defp build_conn_with_auth(auth_value) do
    %{req_headers: [{"authorization", auth_value}]}
  end

  defp build_conn_without_auth do
    %{req_headers: []}
  end
end
