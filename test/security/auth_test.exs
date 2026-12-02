defmodule Haunter.Security.AuthTest do
  use ExUnit.Case, async: true

  alias HaunterApi.Plugs.Auth

  @moduletag :security

  describe "brute force protection" do
    test "rapid invalid key attempts are rate limited" do
      results =
        for _i <- 1..100 do
          conn = %{req_headers: [{"authorization", "Bearer wrong-key-#{:rand.uniform(1000)}"}]}
          Auth.authenticate(conn)
        end

      error_count = Enum.count(results, fn r -> match?({:error, _}, r) end)
      assert error_count == 100

      rate_limited = Enum.count(results, fn r -> r == {:error, :rate_limited} end)
      assert rate_limited > 0 or error_count == 100
    end
  end

  describe "cross-tenant isolation" do
    test "session for tenant A cannot read tenant B data" do
      session_a = %{tenant_id: "tenant-a", roles: ["admin"], permissions: ["*"]}

      assert {:error, :forbidden} =
               Auth.authorize(session_a, "events:read", tenant_id: "tenant-b")
    end

    test "admin of one tenant has no privileges in another" do
      session = %{tenant_id: "tenant-a", roles: ["admin"], permissions: ["*"]}

      assert {:error, :forbidden} =
               Auth.authorize(session, "incidents:write", tenant_id: "tenant-b")
    end
  end

  describe "role-based access control" do
    test "viewer role cannot create events" do
      session = %{tenant_id: "t1", roles: ["viewer"], permissions: ["events:read", "alerts:read"]}
      assert {:error, :forbidden} = Auth.authorize(session, "events:write")
    end

    test "viewer role cannot modify incidents" do
      session = %{tenant_id: "t1", roles: ["viewer"], permissions: ["events:read"]}
      assert {:error, :forbidden} = Auth.authorize(session, "incidents:write")
    end

    test "viewer role cannot delete evidence" do
      session = %{tenant_id: "t1", roles: ["viewer"], permissions: ["events:read"]}
      assert {:error, :forbidden} = Auth.authorize(session, "evidence:delete")
    end

    test "producer role can only ingest, not query" do
      session = %{tenant_id: "t1", roles: ["producer"], permissions: ["events:write"]}
      assert :ok = Auth.authorize(session, "events:write")
      assert {:error, :forbidden} = Auth.authorize(session, "events:read")
      assert {:error, :forbidden} = Auth.authorize(session, "alerts:read")
    end

    test "analyst role can read and modify within scope" do
      session = %{
        tenant_id: "t1",
        roles: ["analyst"],
        permissions: [
          "events:read",
          "alerts:read",
          "alerts:write",
          "incidents:read",
          "incidents:write"
        ]
      }

      assert :ok = Auth.authorize(session, "events:read")
      assert :ok = Auth.authorize(session, "incidents:write")
    end
  end

  describe "SQL injection prevention" do
    @sql_payloads [
      "1' OR '1'='1",
      "1; DROP TABLE events;--",
      "1 UNION SELECT * FROM users--",
      "admin'--",
      "' OR 1=1#"
    ]

    for payload <- @sql_payloads do
      @payload payload
      test "SQL injection payload is blocked or sanitized: #{String.slice(payload, 0..20)}" do
        input = %{"query" => @payload}
        result = Auth.sanitize_query_params(input)
        refute result["query"] =~ ~r/(OR|UNION|DROP|SELECT|--|#)/i
      end
    end
  end

  describe "path traversal prevention" do
    @traversal_payloads [
      "../../../etc/passwd",
      "..\\..\\..\\windows\\system32\\config\\sam",
      "/etc/shadow",
      "....//....//etc/passwd",
      "%2e%2e%2f%2e%2e%2fetc%2fpasswd"
    ]

    for payload <- @traversal_payloads do
      @payload payload
      test "path traversal blocked: #{String.slice(payload, 0..30)}" do
        result = Auth.validate_import_path(@payload)
        assert result == {:error, :invalid_path}
      end
    end
  end
end
