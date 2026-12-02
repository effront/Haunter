defmodule Haunter.Nightmare.IncidentGrouper do
  use GenServer

  @group_window_seconds 600
  @alert_threshold 3

  defstruct [:groups, :config]

  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: opts[:name] || __MODULE__)
  end

  def process_alerts(alerts) when is_list(alerts) do
    GenServer.cast(__MODULE__, {:process_alerts, alerts})
  end

  @impl true
  def init(opts) do
    config = %{
      group_window_seconds: Keyword.get(opts, :group_window_seconds, @group_window_seconds),
      alert_threshold: Keyword.get(opts, :alert_threshold, @alert_threshold)
    }

    {:ok, %__MODULE__{groups: %{}, config: config}}
  end

  @impl true
  def handle_cast({:process_alerts, alerts}, state) do
    now = DateTime.utc_now()

    new_groups =
      Enum.reduce(alerts, state.groups, fn alert, groups ->
        group_key = compute_group_key(alert)
        group = Map.get(groups, group_key, new_group(now))

        updated_group = %{
          group
          | alert_ids: [alert.alert_id | group.alert_ids],
            last_updated: now
        }

        Map.put(groups, group_key, updated_group)
      end)

    {incidents, final_groups} = check_thresholds(new_groups, state.config)
    create_incidents(incidents)

    {:noreply, %{state | groups: final_groups}}
  end

  defp compute_group_key(alert) do
    rule_id = alert.rule_id
    severity = alert.severity
    "#{rule_id}:#{severity}"
  end

  defp new_group(now) do
    %{
      alert_ids: [],
      created_at: now,
      last_updated: now,
      incident_created: false
    }
  end

  defp check_thresholds(groups, config) do
    {to_create, updated} =
      Enum.reduce(groups, {[], %{}}, fn {key, group}, {incidents, acc} ->
        count = length(group.alert_ids)

        if count >= config.alert_threshold and not group.incident_created do
          incident = %{
            incident_id: UUID.uuid4(),
            title: "Correlated incident: #{key}",
            alert_ids: group.alert_ids,
            priority: infer_priority(key),
            state: "new",
            created_at: DateTime.utc_now()
          }

          {[incident | incidents], Map.put(acc, key, %{group | incident_created: true})}
        else
          {incidents, Map.put(acc, key, group)}
        end
      end)

    {to_create, updated}
  end

  defp infer_priority(group_key) do
    cond do
      String.contains?(group_key, "critical") -> "urgent"
      String.contains?(group_key, "high") -> "high"
      String.contains?(group_key, "medium") -> "medium"
      true -> "low"
    end
  end

  defp create_incidents([]), do: :ok

  defp create_incidents(incidents) do
    now = DateTime.utc_now()

    rows =
      Enum.map(incidents, fn incident ->
        %{
          id: Ecto.UUID.generate(),
          incident_id: incident.incident_id,
          title: incident.title,
          priority: incident.priority,
          state: incident.state,
          alert_ids: incident.alert_ids,
          inserted_at: now,
          updated_at: now
        }
      end)

    try do
      Haunter.Repo.insert_all("incidents", rows)
    rescue
      _ -> :ok
    end

    for incident <- incidents do
      :telemetry.execute([:haunter, :nightmare, :incident_created], %{count: 1}, %{
        incident_id: incident.incident_id,
        priority: incident.priority,
        alert_count: length(incident.alert_ids)
      })
    end
  end
end
