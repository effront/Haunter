defmodule Haunter.Specter.Pipeline do
  use Broadway

  alias Haunter.Specter.{Normalizer, Validator}
  alias Haunter.Phantom.Engine, as: PhantomEngine
  alias Haunter.Phantom.RuleStore

  @default_batch_size 50
  @default_concurrency 4

  def start_link(opts \\ []) do
    Broadway.start_link(__MODULE__,
      name: opts[:name] || __MODULE__,
      producer: [
        module: {Haunter.Specter.Producer, opts[:producer_opts] || []},
        concurrency: 1
      ],
      processors: [
        default: [
          concurrency: Keyword.get(opts, :processor_concurrency, @default_concurrency)
        ]
      ],
      batchers: [
        default: [
          batch_size: Keyword.get(opts, :batch_size, @default_batch_size),
          batch_timeout: Keyword.get(opts, :batch_timeout, 2_000),
          concurrency: 2
        ]
      ]
    )
  end

  @impl true
  def handle_message(_, %Broadway.Message{data: inbox_item} = message, _context) do
    source_id = Map.get(inbox_item, :source_id, "unknown")
    payload = decode_payload(Map.get(inbox_item, :payload))

    case process_event(payload, source_id) do
      {:ok, processed} ->
        :telemetry.execute([:haunter, :specter, :event_processed], %{count: 1}, %{
          source_id: source_id
        })

        Broadway.Message.put_data(message, processed)

      {:error, reason} ->
        :telemetry.execute([:haunter, :specter, :event_failed], %{count: 1}, %{
          source_id: source_id,
          reason: reason
        })

        Broadway.Message.failed(message, reason)
    end
  end

  @impl true
  def handle_batch(_, messages, _batch_info, _context) do
    events = for %{data: data} <- messages, data.event != nil, do: data.event
    alerts = for %{data: data} <- messages, alert <- data.alerts, do: alert

    persist_batch(events, alerts)

    for %{data: data} <- messages, data.correlations != [] do
      Enum.each(data.correlations, fn correlation ->
        send_correlation(correlation)
      end)
    end

    messages
  end

  defp process_event(payload, source_id) do
    with {:ok, normalized} <- Normalizer.normalize(payload, source_id),
         {:ok, validated} <- Validator.validate(normalized) do
      rules = safe_get_rules()
      rule_matches = PhantomEngine.evaluate(validated, rules)

      alerts =
        Enum.map(rule_matches, fn {rule, evidence} ->
          %{
            alert_id: UUID.uuid4(),
            rule_id: rule.id,
            rule_version: rule.version,
            rule_hash: rule.hash,
            severity: rule.severity,
            event_ids: [validated.event_id],
            evidence: evidence,
            status: "new",
            created_at: DateTime.utc_now()
          }
        end)

      enrichments = safe_match_indicators(validated)

      enriched_event =
        if enrichments != [] do
          Map.put(validated, :indicator_matches, enrichments)
        else
          validated
        end

      correlations = build_correlations(validated, rule_matches)

      {:ok,
       %{
         event: enriched_event,
         alerts: alerts,
         correlations: correlations
       }}
    end
  end

  defp safe_get_rules do
    try do
      RuleStore.get_active_rules()
    rescue
      _ -> []
    catch
      :exit, _ -> []
    end
  end

  defp safe_match_indicators(event) do
    try do
      Haunter.Wraith.match_indicators(event)
    rescue
      _ -> []
    catch
      :exit, _ -> []
    end
  end

  defp build_correlations(event, rule_matches) do
    for {rule, _evidence} <- rule_matches,
        rule.aggregate != nil do
      %{
        event: event,
        rule: rule,
        group_keys: Map.get(rule.aggregate, :group_by, []),
        window_seconds: Map.get(rule.aggregate, :window_seconds, 300)
      }
    end
  end

  defp persist_batch(events, alerts) do
    now = DateTime.utc_now()

    event_rows =
      Enum.map(events, fn event ->
        %{
          id: Ecto.UUID.generate(),
          event_id: event.event_id,
          source_id: event.source_id,
          occurred_at: event.occurred_at,
          ingested_at: event.ingested_at,
          event_type: event.event_type,
          category: event.category,
          payload: Jason.encode!(event),
          idempotency_key: event.idempotency_key,
          inserted_at: now,
          updated_at: now
        }
      end)

    alert_rows =
      Enum.map(alerts, fn alert ->
        %{
          id: Ecto.UUID.generate(),
          alert_id: alert.alert_id,
          rule_id: alert.rule_id,
          rule_version: alert.rule_version,
          rule_hash: alert.rule_hash,
          severity: alert.severity,
          event_ids: alert.event_ids,
          evidence: Jason.encode!(alert.evidence),
          status: alert.status,
          inserted_at: now,
          updated_at: now
        }
      end)

    try do
      Haunter.Repo.transaction(fn ->
        if event_rows != [] do
          Haunter.Repo.insert_all("events", event_rows,
            on_conflict: :nothing,
            conflict_target: :idempotency_key
          )
        end

        if alert_rows != [] do
          Haunter.Repo.insert_all("alerts", alert_rows)
        end
      end)
    rescue
      e ->
        :telemetry.execute([:haunter, :specter, :persist_error], %{count: 1}, %{
          error: Exception.message(e)
        })
    end
  end

  defp send_correlation(correlation) do
    try do
      Haunter.Nightmare.Correlator.process_event(correlation)
    rescue
      _ -> :ok
    catch
      :exit, _ -> :ok
    end
  end

  defp decode_payload(payload) when is_binary(payload) do
    case Jason.decode(payload) do
      {:ok, map} -> map
      _ -> %{}
    end
  end

  defp decode_payload(payload) when is_map(payload), do: payload
  defp decode_payload(_), do: %{}
end
