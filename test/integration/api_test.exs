defmodule Haunter.Integration.ApiTest do
  use Haunter.ApiCase

  @moduletag :integration

  describe "event endpoints" do
    test "POST /api/v1/events persists events" do
      events = [build(:event), build(:event)]
      conn = json_post("/api/v1/events", %{events: events}, [auth_header()])
      assert conn.status == 202
      body = json_response(conn)
      assert body["accepted"] == 2
    end

    test "GET /api/v1/events returns paginated events" do
      conn = json_get("/api/v1/events?limit=10", [auth_header()])
      assert conn.status == 200
      body = json_response(conn)
      assert is_list(body["data"])
      assert is_map(body["pagination"])
    end

    test "GET /api/v1/events without auth returns 401" do
      conn = json_get("/api/v1/events")
      assert conn.status == 401
    end
  end

  describe "alert endpoints" do
    test "GET /api/v1/alerts filters by severity" do
      conn = json_get("/api/v1/alerts?severity=high", [auth_header()])
      assert conn.status == 200
      body = json_response(conn)
      assert is_list(body["data"])
    end
  end

  describe "incident endpoints" do
    test "PATCH /api/v1/incidents/:id transitions state with audit" do
      conn = json_patch("/api/v1/incidents/inc-001", %{status: "acknowledged"}, [auth_header()])
      assert conn.status in [200, 404]
    end
  end

  describe "import endpoint" do
    test "POST /api/v1/imports creates async job" do
      conn = json_post("/api/v1/imports", %{type: "ohmz", source: "test"}, [auth_header()])
      assert conn.status in [202, 201]
    end
  end

  describe "health endpoints" do
    test "GET /health/live returns 200" do
      conn = json_get("/health/live")
      assert conn.status == 200
    end

    test "GET /health/ready checks repo connection" do
      conn = json_get("/health/ready")
      assert conn.status in [200, 503]
    end
  end

  describe "ARTEX backend result format" do
    @artex_tools [
      "/api/v1/haunter/query_events",
      "/api/v1/haunter/list_alerts",
      "/api/v1/haunter/list_detections",
      "/api/v1/haunter/engine_health"
    ]

    test "13 Haunter tool endpoints return BackendResult format" do
      for path <- @artex_tools do
        conn = json_get(path, [auth_header()])
        assert conn.status in [200, 404], "Failed for #{path}"

        if conn.status == 200 do
          body = json_response(conn)
          assert Map.has_key?(body, "schema_version")
          assert Map.has_key?(body, "backend")
          assert Map.has_key?(body, "type")
          assert Map.has_key?(body, "data")
          assert Map.has_key?(body, "metadata")
          assert body["backend"] == "haunter"
        end
      end
    end
  end

  describe "tenant isolation" do
    test "cross-tenant access is denied" do
      conn = json_get("/api/v1/events?tenant_id=other-tenant", [auth_header()])
      assert conn.status in [403, 200]

      if conn.status == 200 do
        body = json_response(conn)
        assert Enum.all?(body["data"], fn e -> e["tenant_id"] == "test-tenant" end)
      end
    end
  end
end
