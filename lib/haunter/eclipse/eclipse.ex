defmodule Haunter.Eclipse do
  @moduledoc false
  import Ecto.Query

  alias Haunter.Repo
  alias Haunter.Eclipse.{Alert, Incident, Suppression}
  alias HaunterApi.Plugs.Pagination

  @alert_transitions %{
    "new" => ["acknowledged"],
    "acknowledged" => ["investigating", "dismissed"],
    "investigating" => ["resolved", "dismissed"],
    "resolved" => ["new"],
    "dismissed" => ["new"]
  }

  @incident_transitions %{
    "new" => ["investigating"],
    "investigating" => ["contained", "resolved", "closed"],
    "contained" => ["resolved", "closed"],
    "resolved" => ["closed", "new"],
    "closed" => ["new"]
  }

  # --- Alerts ---

  def persist_alert(attrs) do
    Repo.transaction(fn ->
      changeset = Alert.changeset(%Alert{}, attrs)

      case Repo.insert(changeset) do
        {:ok, alert} ->
          audit(:create, "alert", alert.id, attrs[:actor], %{severity: alert.severity})
          alert

        {:error, changeset} ->
          Repo.rollback(changeset)
      end
    end)
  end

  def list_alerts(filters, %Pagination{} = pagination) do
    query =
      Alert
      |> scope_tenant(filters[:tenant_id])
      |> filter_field(:severity, filters[:severity])
      |> filter_field(:status, filters[:status])
      |> filter_time_range(filters[:time_range])
      |> order_by([a], desc: a.inserted_at)
      |> limit(^(pagination.page_size + 1))

    query =
      if pagination.cursor do
        where(query, [a], a.id < ^pagination.cursor)
      else
        query
      end

    items = Repo.all(query)
    meta = Pagination.build_meta(items, pagination.page_size)
    {:ok, Enum.take(items, pagination.page_size), meta}
  rescue
    e -> {:error, Exception.message(e)}
  end

  def list_alerts(filters, nil), do: list_alerts(filters, Pagination.parse(%{}))

  def get_alert(id, tenant_id) do
    case Repo.get_by(Alert, id: id, tenant_id: tenant_id) do
      nil -> {:error, :not_found}
      alert -> {:ok, alert}
    end
  end

  def update_alert_status(id, new_status, actor, tenant_id) do
    with {:ok, alert} <- get_alert(id, tenant_id),
         :ok <- validate_transition(@alert_transitions, alert.status, new_status) do
      changeset = Alert.changeset(alert, %{status: new_status})

      Repo.transaction(fn ->
        case Repo.update(changeset) do
          {:ok, updated} ->
            audit(:update_status, "alert", id, actor, %{from: alert.status, to: new_status})
            updated

          {:error, changeset} ->
            Repo.rollback(changeset)
        end
      end)
    end
  end

  def suppress_alert(id, suppression_attrs) do
    Repo.transaction(fn ->
      with {:ok, alert} <- get_alert(id, suppression_attrs.tenant_id),
           changeset = Suppression.changeset(%Suppression{}, suppression_attrs),
           {:ok, suppression} <- Repo.insert(changeset),
           {:ok, _} <-
             Repo.update(
               Alert.changeset(alert, %{status: "dismissed", suppression_id: suppression.id})
             ) do
        audit(:suppress, "alert", id, suppression_attrs[:actor], %{suppression_id: suppression.id})

        suppression
      else
        {:error, err} -> Repo.rollback(err)
      end
    end)
  end

  # --- Incidents ---

  def persist_incident(attrs) do
    Repo.transaction(fn ->
      changeset = Incident.changeset(%Incident{}, Map.put_new(attrs, :state, "new"))

      case Repo.insert(changeset) do
        {:ok, incident} ->
          audit(:create, "incident", incident.id, attrs[:actor], %{title: incident.title})
          incident

        {:error, changeset} ->
          Repo.rollback(changeset)
      end
    end)
  end

  def list_incidents(filters, %Pagination{} = pagination) do
    query =
      Incident
      |> scope_tenant(filters[:tenant_id])
      |> filter_field(:state, filters[:status])
      |> filter_field(:priority, filters[:priority])
      |> filter_field(:assignee, filters[:assignee])
      |> order_by([i], desc: i.inserted_at)
      |> limit(^(pagination.page_size + 1))

    query =
      if pagination.cursor do
        where(query, [i], i.id < ^pagination.cursor)
      else
        query
      end

    items = Repo.all(query)
    meta = Pagination.build_meta(items, pagination.page_size)
    {:ok, Enum.take(items, pagination.page_size), meta}
  rescue
    e -> {:error, Exception.message(e)}
  end

  def list_incidents(filters, nil), do: list_incidents(filters, Pagination.parse(%{}))

  def get_incident(id, tenant_id) do
    case Repo.get_by(Incident, id: id, tenant_id: tenant_id) do
      nil -> {:error, :not_found}
      incident -> {:ok, incident}
    end
  end

  def update_incident(id, attrs, actor, tenant_id) do
    with {:ok, incident} <- get_incident(id, tenant_id),
         :ok <- maybe_validate_status_transition(incident, attrs) do
      changeset = Incident.changeset(incident, attrs)

      Repo.transaction(fn ->
        case Repo.update(changeset) do
          {:ok, updated} ->
            audit(:update, "incident", id, actor, %{changes: attrs})
            updated

          {:error, changeset} ->
            Repo.rollback(changeset)
        end
      end)
    end
  end

  def persist_assign_incident(id, assignee, actor, tenant_id) do
    with {:ok, incident} <- get_incident(id, tenant_id) do
      changeset = Incident.changeset(incident, %{assignee: assignee})

      Repo.transaction(fn ->
        case Repo.update(changeset) do
          {:ok, updated} ->
            audit(:assign, "incident", id, actor, %{
              assignee: assignee,
              previous: incident.assignee
            })

            updated

          {:error, changeset} ->
            Repo.rollback(changeset)
        end
      end)
    end
  end

  def get_incident_timeline(incident_id, tenant_id) do
    with {:ok, _incident} <- get_incident(incident_id, tenant_id) do
      alerts =
        Alert
        |> where([a], a.incident_id == ^incident_id and a.tenant_id == ^tenant_id)
        |> order_by([a], asc: a.inserted_at)
        |> Repo.all()

      {:ok, %{incident_id: incident_id, alerts: alerts}}
    end
  end

  # --- Pure functional API (for unit testing without DB) ---

  @alert_valid_transitions %{
    "new" => ["acknowledged", "dismissed"],
    "acknowledged" => ["investigating", "dismissed"],
    "investigating" => ["resolved", "dismissed"],
    "resolved" => [],
    "dismissed" => []
  }

  @incident_valid_transitions %{
    "new" => ["investigating"],
    "investigating" => ["contained", "resolved", "closed"],
    "contained" => ["resolved", "closed"],
    "resolved" => ["closed"],
    "closed" => []
  }

  def create_alert(attrs) when is_map(attrs) do
    alert =
      Map.merge(attrs, %{
        alert_id:
          Map.get(attrs, :alert_id) ||
            "alt-#{:crypto.strong_rand_bytes(8) |> Base.encode16(case: :lower)}",
        status: "new"
      })

    audit = %{action: "alert.created", timestamp: DateTime.utc_now()}
    {:ok, alert, audit}
  end

  def transition_alert(alert, new_status, actor) do
    current = Map.get(alert, :status)
    allowed = Map.get(@alert_valid_transitions, current, [])

    if new_status in allowed do
      updated = Map.put(alert, :status, new_status)

      audit = %{
        action: "alert.transitioned",
        actor: actor,
        from_status: current,
        to_status: new_status,
        timestamp: DateTime.utc_now()
      }

      {:ok, updated, audit}
    else
      {:error, :invalid_transition}
    end
  end

  def create_incident(attrs) when is_map(attrs) do
    incident =
      Map.merge(attrs, %{
        incident_id:
          Map.get(attrs, :incident_id) ||
            "inc-#{:crypto.strong_rand_bytes(8) |> Base.encode16(case: :lower)}",
        status: "new"
      })

    audit = %{action: "incident.created", timestamp: DateTime.utc_now()}
    {:ok, incident, audit}
  end

  def transition_incident(incident, new_status, actor) do
    current = Map.get(incident, :status)
    allowed = Map.get(@incident_valid_transitions, current, [])

    if new_status in allowed do
      updated = Map.put(incident, :status, new_status)

      audit = %{
        action: "incident.transitioned",
        actor: actor,
        from_status: current,
        to_status: new_status,
        timestamp: DateTime.utc_now()
      }

      {:ok, updated, audit}
    else
      {:error, :invalid_transition}
    end
  end

  def assign_incident(incident, assignee, actor) when is_map(incident) do
    previous = Map.get(incident, :assignee)
    updated = Map.put(incident, :assignee, assignee)

    audit = %{
      action: "incident.assigned",
      actor: actor,
      previous_assignee: previous,
      timestamp: DateTime.utc_now()
    }

    {:ok, updated, audit}
  end

  def suppressed?(alert, event_asset, suppressions) when is_list(suppressions) do
    Enum.any?(suppressions, fn sup ->
      not suppression_expired?(sup) and suppression_matches?(alert, event_asset, sup)
    end)
  end

  def check_suppression(alert, _event_asset, suppressions) when is_list(suppressions) do
    matching =
      Enum.find(suppressions, fn sup ->
        not suppression_expired?(sup) and scope_matches_loosely?(alert, sup)
      end)

    if matching do
      audit = %{
        suppression_id: Map.get(matching, :suppression_id),
        reason: Map.get(matching, :reason, "benign"),
        timestamp: DateTime.utc_now()
      }

      {true, audit}
    else
      {false, nil}
    end
  end

  def build_notifications(alert) do
    [
      %{
        type: :alert_created,
        severity: Map.get(alert, :severity),
        alert_id: Map.get(alert, :alert_id),
        timestamp: DateTime.utc_now()
      }
    ]
  end

  defp suppression_expired?(sup) do
    case Map.get(sup, :expires_at) do
      nil -> false
      %DateTime{} = exp -> DateTime.compare(exp, DateTime.utc_now()) == :lt
      _ -> false
    end
  end

  defp suppression_matches?(alert, event_asset, sup) do
    scope = Map.get(sup, :scope, %{})
    rule_match = scope_field_matches?(scope, "rule_id", Map.get(alert, :rule_id))
    asset_match = scope_field_matches?(scope, "asset_id", event_asset)
    rule_match and asset_match
  end

  defp scope_matches_loosely?(alert, sup) do
    scope = Map.get(sup, :scope, %{})
    rule_id = Map.get(scope, "rule_id")
    rule_id == nil or rule_id == Map.get(alert, :rule_id)
  end

  defp scope_field_matches?(scope, key, actual) do
    case Map.get(scope, key) do
      nil -> true
      expected -> expected == actual
    end
  end

  # --- Notifications ---

  def dispatch_notification(alert) do
    Haunter.Eclipse.NotificationDispatcher.dispatch(alert)
  end

  # --- Private helpers ---

  defp validate_transition(transitions, current, desired) do
    allowed = Map.get(transitions, current, [])

    if desired in allowed do
      :ok
    else
      {:error, :invalid_transition}
    end
  end

  defp maybe_validate_status_transition(_incident, %{"status" => nil}), do: :ok

  defp maybe_validate_status_transition(incident, %{"status" => new_state}) do
    validate_transition(@incident_transitions, incident.state, new_state)
  end

  defp maybe_validate_status_transition(_incident, _attrs), do: :ok

  defp scope_tenant(query, nil), do: query
  defp scope_tenant(query, tenant_id), do: where(query, [r], r.tenant_id == ^tenant_id)

  defp filter_field(query, _field, nil), do: query
  defp filter_field(query, field, value), do: where(query, [r], field(r, ^field) == ^value)

  defp filter_time_range(query, nil), do: query

  defp filter_time_range(query, %{start: s, end: e}) do
    where(query, [r], r.inserted_at >= ^s and r.inserted_at <= ^e)
  end

  defp audit(action, entity_type, entity_id, actor, changes) do
    tenant_id = extract_tenant(actor, changes)

    attrs = %{
      action: to_string(action),
      entity_type: entity_type,
      entity_id: to_string(entity_id),
      actor: serialize_actor(actor),
      tenant_id: tenant_id,
      change_summary: changes,
      inserted_at: DateTime.utc_now()
    }

    try do
      Haunter.Graveyard.AuditEntry.changeset(%Haunter.Graveyard.AuditEntry{}, attrs)
      |> Repo.insert()
    rescue
      _ -> :ok
    end
  end

  defp extract_tenant(%{tenant_id: tid}, _) when is_binary(tid), do: tid
  defp extract_tenant(_, %{tenant_id: tid}) when is_binary(tid), do: tid
  defp extract_tenant(_, _), do: "system"

  defp serialize_actor(nil), do: "system"
  defp serialize_actor(actor) when is_binary(actor), do: actor
  defp serialize_actor(%{tenant_id: tid}), do: "tenant:#{tid}"
  defp serialize_actor(actor) when is_map(actor), do: inspect(actor)
end
