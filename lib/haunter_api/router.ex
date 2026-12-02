defmodule HaunterApi.Router do
  @moduledoc false
  use Plug.Router

  alias HaunterApi.Controllers.{
    AlertController,
    EventController,
    HaunterController,
    HealthController,
    ImportController,
    IncidentController,
    ReplayController,
    RuleController
  }

  plug(:match)
  plug(:dispatch)

  # --- Health (unauthenticated) ---

  get "/health/live" do
    HealthController.live(conn)
  end

  get "/health/ready" do
    HealthController.ready(conn)
  end

  # --- Core API ---

  get "/api/v1/events" do
    EventController.index(conn)
  end

  post "/api/v1/events" do
    EventController.create(conn)
  end

  get "/api/v1/alerts" do
    AlertController.index(conn)
  end

  get "/api/v1/alerts/:id" do
    AlertController.show(conn)
  end

  get "/api/v1/incidents" do
    IncidentController.index(conn)
  end

  patch "/api/v1/incidents/:id" do
    IncidentController.update(conn)
  end

  post "/api/v1/rules/validate" do
    RuleController.validate(conn)
  end

  post "/api/v1/replays" do
    ReplayController.create(conn)
  end

  get "/api/v1/replays/:id" do
    ReplayController.show(conn)
  end

  post "/api/v1/imports" do
    ImportController.create(conn)
  end

  # --- ARTEX read-only tools (13 endpoints) ---

  get "/api/v1/haunter/events" do
    HaunterController.query_events(conn)
  end

  get "/api/v1/haunter/alerts" do
    HaunterController.list_alerts(conn)
  end

  get "/api/v1/haunter/incidents/:id" do
    HaunterController.get_incident(conn)
  end

  get "/api/v1/haunter/incidents/:id/timeline" do
    HaunterController.get_timeline(conn)
  end

  get "/api/v1/haunter/correlations" do
    HaunterController.correlate_events(conn)
  end

  get "/api/v1/haunter/ioc" do
    HaunterController.lookup_ioc(conn)
  end

  get "/api/v1/haunter/assets/:id/risk" do
    HaunterController.asset_risk(conn)
  end

  get "/api/v1/haunter/detections" do
    HaunterController.list_detections(conn)
  end

  get "/api/v1/haunter/coverage" do
    HaunterController.detection_coverage(conn)
  end

  get "/api/v1/haunter/honeypot" do
    HaunterController.honeypot_activity(conn)
  end

  get "/api/v1/haunter/findings" do
    HaunterController.search_findings(conn)
  end

  get "/api/v1/haunter/purple-team/:id" do
    HaunterController.purple_team_report(conn)
  end

  get "/api/v1/haunter/health" do
    HaunterController.engine_health(conn)
  end

  # --- Catch-all ---

  match _ do
    HaunterApi.JSON.error(conn, "not found", 404)
  end
end
