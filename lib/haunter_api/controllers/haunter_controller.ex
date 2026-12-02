defmodule HaunterApi.Controllers.HaunterController do
  @moduledoc false
  alias HaunterApi.JSON
  alias HaunterApi.Plugs.Pagination

  def query_events(conn) do
    with {:ok, time_range} <- require_time_range(conn.params) do
      tenant_id = conn.assigns.tenant_id
      pagination = Pagination.parse(conn.params)
      started = System.monotonic_time(:millisecond)

      filters = %{
        tenant_id: tenant_id,
        time_range: time_range,
        event_type: conn.params["event_type"],
        source_id: conn.params["source_id"],
        asset_id: conn.params["asset_id"]
      }

      case Haunter.Graveyard.list_events(filters, pagination) do
        {:ok, events, meta} ->
          duration = System.monotonic_time(:millisecond) - started

          JSON.backend_result(conn, "events", events, %{
            duration_ms: duration,
            from_cache: false,
            observed_at: DateTime.utc_now(),
            next_cursor: meta.next_cursor
          })

        {:error, reason} ->
          JSON.error(conn, to_string(reason), 400)
      end
    else
      {:error, msg} -> JSON.error(conn, msg, 400)
    end
  end

  def list_alerts(conn) do
    tenant_id = conn.assigns.tenant_id
    pagination = Pagination.parse(conn.params)
    started = System.monotonic_time(:millisecond)

    filters = %{
      tenant_id: tenant_id,
      severity: conn.params["severity"],
      status: conn.params["status"]
    }

    case Haunter.Eclipse.list_alerts(filters, pagination) do
      {:ok, alerts, meta} ->
        duration = System.monotonic_time(:millisecond) - started

        JSON.backend_result(conn, "alerts", alerts, %{
          duration_ms: duration,
          from_cache: false,
          observed_at: DateTime.utc_now(),
          next_cursor: meta.next_cursor
        })

      {:error, reason} ->
        JSON.error(conn, to_string(reason), 400)
    end
  end

  def get_incident(conn) do
    tenant_id = conn.assigns.tenant_id
    incident_id = conn.params["id"]
    started = System.monotonic_time(:millisecond)

    case Haunter.Eclipse.get_incident(incident_id, tenant_id) do
      {:ok, incident} ->
        duration = System.monotonic_time(:millisecond) - started

        JSON.backend_result(conn, "incidents", incident, %{
          duration_ms: duration,
          from_cache: false,
          observed_at: DateTime.utc_now(),
          next_cursor: nil
        })

      {:error, :not_found} ->
        JSON.error(conn, "incident not found", 404)
    end
  end

  def correlate_events(conn) do
    with {:ok, time_range} <- require_time_range(conn.params) do
      tenant_id = conn.assigns.tenant_id
      pagination = Pagination.parse(conn.params)
      started = System.monotonic_time(:millisecond)

      filters = %{
        tenant_id: tenant_id,
        time_range: time_range,
        entity_key: conn.params["entity_key"]
      }

      case Haunter.Nightmare.query_correlations(filters, pagination) do
        {:ok, correlations, meta} ->
          duration = System.monotonic_time(:millisecond) - started

          JSON.backend_result(conn, "events", correlations, %{
            duration_ms: duration,
            from_cache: false,
            observed_at: DateTime.utc_now(),
            next_cursor: meta.next_cursor
          })

        {:error, reason} ->
          JSON.error(conn, to_string(reason), 400)
      end
    else
      {:error, msg} -> JSON.error(conn, msg, 400)
    end
  end

  def lookup_ioc(conn) do
    with {:ok, indicator} <- require_param(conn.params, "indicator") do
      tenant_id = conn.assigns.tenant_id
      started = System.monotonic_time(:millisecond)

      case Haunter.Wraith.lookup_indicator(indicator, tenant_id) do
        {:ok, results} ->
          duration = System.monotonic_time(:millisecond) - started

          JSON.backend_result(conn, "ioc", results, %{
            duration_ms: duration,
            from_cache: false,
            observed_at: DateTime.utc_now(),
            next_cursor: nil
          })

        {:error, reason} ->
          JSON.error(conn, to_string(reason), 400)
      end
    else
      {:error, msg} -> JSON.error(conn, msg, 400)
    end
  end

  def asset_risk(conn) do
    tenant_id = conn.assigns.tenant_id
    asset_id = conn.params["id"]
    started = System.monotonic_time(:millisecond)

    case Haunter.Oracle.get_asset_risk(asset_id, tenant_id) do
      {:ok, risk} ->
        duration = System.monotonic_time(:millisecond) - started

        JSON.backend_result(conn, "assets", risk, %{
          duration_ms: duration,
          from_cache: false,
          observed_at: DateTime.utc_now(),
          next_cursor: nil
        })

      {:error, :not_found} ->
        JSON.error(conn, "asset not found", 404)
    end
  end

  def get_timeline(conn) do
    tenant_id = conn.assigns.tenant_id
    incident_id = conn.params["id"]
    started = System.monotonic_time(:millisecond)

    case Haunter.Eclipse.get_incident_timeline(incident_id, tenant_id) do
      {:ok, timeline} ->
        duration = System.monotonic_time(:millisecond) - started

        JSON.backend_result(conn, "events", timeline, %{
          duration_ms: duration,
          from_cache: false,
          observed_at: DateTime.utc_now(),
          next_cursor: nil
        })

      {:error, :not_found} ->
        JSON.error(conn, "incident not found", 404)
    end
  end

  def list_detections(conn) do
    tenant_id = conn.assigns.tenant_id
    pagination = Pagination.parse(conn.params)
    started = System.monotonic_time(:millisecond)

    case Haunter.Phantom.list_detections(tenant_id, pagination) do
      {:ok, detections, meta} ->
        duration = System.monotonic_time(:millisecond) - started

        JSON.backend_result(conn, "findings", detections, %{
          duration_ms: duration,
          from_cache: false,
          observed_at: DateTime.utc_now(),
          next_cursor: meta.next_cursor
        })

      {:error, reason} ->
        JSON.error(conn, to_string(reason), 400)
    end
  end

  def detection_coverage(conn) do
    tenant_id = conn.assigns.tenant_id
    started = System.monotonic_time(:millisecond)

    case Haunter.Oracle.detection_coverage(tenant_id) do
      {:ok, coverage} ->
        duration = System.monotonic_time(:millisecond) - started

        JSON.backend_result(conn, "coverage", coverage, %{
          duration_ms: duration,
          from_cache: false,
          observed_at: DateTime.utc_now(),
          next_cursor: nil
        })

      {:error, reason} ->
        JSON.error(conn, to_string(reason), 400)
    end
  end

  def honeypot_activity(conn) do
    tenant_id = conn.assigns.tenant_id
    pagination = Pagination.parse(conn.params)
    started = System.monotonic_time(:millisecond)

    case Haunter.Poltergeist.list_activity(tenant_id, pagination) do
      {:ok, activity, meta} ->
        duration = System.monotonic_time(:millisecond) - started

        JSON.backend_result(conn, "events", activity, %{
          duration_ms: duration,
          from_cache: false,
          observed_at: DateTime.utc_now(),
          next_cursor: meta.next_cursor
        })

      {:error, reason} ->
        JSON.error(conn, to_string(reason), 400)
    end
  end

  def search_findings(conn) do
    with {:ok, query} <- require_param(conn.params, "query") do
      tenant_id = conn.assigns.tenant_id
      pagination = Pagination.parse(conn.params)
      started = System.monotonic_time(:millisecond)

      case Haunter.Oracle.search_findings(query, tenant_id, pagination) do
        {:ok, findings, meta} ->
          duration = System.monotonic_time(:millisecond) - started

          JSON.backend_result(conn, "findings", findings, %{
            duration_ms: duration,
            from_cache: false,
            observed_at: DateTime.utc_now(),
            next_cursor: meta.next_cursor
          })

        {:error, reason} ->
          JSON.error(conn, to_string(reason), 400)
      end
    else
      {:error, msg} -> JSON.error(conn, msg, 400)
    end
  end

  def purple_team_report(conn) do
    tenant_id = conn.assigns.tenant_id
    assessment_id = conn.params["id"]
    started = System.monotonic_time(:millisecond)

    case Haunter.Oracle.purple_team_report(assessment_id, tenant_id) do
      {:ok, report} ->
        duration = System.monotonic_time(:millisecond) - started

        JSON.backend_result(conn, "coverage", report, %{
          duration_ms: duration,
          from_cache: false,
          observed_at: DateTime.utc_now(),
          next_cursor: nil
        })

      {:error, :not_found} ->
        JSON.error(conn, "assessment not found", 404)
    end
  end

  def engine_health(conn) do
    started = System.monotonic_time(:millisecond)

    health = %{
      node: node(),
      uptime_seconds: :erlang.statistics(:wall_clock) |> elem(0) |> div(1000),
      memory_mb: :erlang.memory(:total) |> div(1_048_576),
      process_count: :erlang.system_info(:process_count),
      pipeline: "ok",
      database: check_db()
    }

    duration = System.monotonic_time(:millisecond) - started

    JSON.backend_result(conn, "health", health, %{
      duration_ms: duration,
      from_cache: false,
      observed_at: DateTime.utc_now(),
      next_cursor: nil
    })
  end

  defp check_db do
    try do
      Haunter.Repo.query!("SELECT 1")
      "ok"
    rescue
      _ -> "unavailable"
    end
  end

  defp require_time_range(params) do
    with {:ok, start_str} <- require_param(params, "start"),
         {:ok, end_str} <- require_param(params, "end"),
         {:ok, start_dt, _} <- DateTime.from_iso8601(start_str),
         {:ok, end_dt, _} <- DateTime.from_iso8601(end_str) do
      {:ok, %{start: start_dt, end: end_dt}}
    else
      {:error, msg} when is_binary(msg) -> {:error, msg}
      _ -> {:error, "invalid time_range: requires 'start' and 'end' as ISO8601"}
    end
  end

  defp require_param(params, key) do
    case Map.get(params, key) do
      nil -> {:error, "required parameter: '#{key}'"}
      "" -> {:error, "required parameter: '#{key}' must not be empty"}
      val -> {:ok, val}
    end
  end
end
