defmodule Haunter.Eclipse.NotificationDispatcher do
  @moduledoc false
  require Logger

  @max_retries 3
  @base_backoff_ms 1_000

  def dispatch(alert) do
    channels = Application.get_env(:haunter, :notification_channels, [])

    Enum.each(channels, fn channel ->
      Task.Supervisor.start_child(
        Haunter.TaskSupervisor,
        fn -> deliver(channel, alert, 0) end
      )
    end)

    :ok
  end

  defp deliver(channel, alert, attempt) do
    payload = build_payload(alert)

    case send_to_channel(channel, payload) do
      :ok ->
        Logger.info("Notification delivered",
          channel: channel.type,
          alert_id: alert.id,
          attempt: attempt + 1
        )

      {:error, reason} when attempt < @max_retries ->
        backoff = (@base_backoff_ms * :math.pow(2, attempt)) |> trunc()

        Logger.warning("Notification delivery failed, retrying",
          channel: channel.type,
          alert_id: alert.id,
          attempt: attempt + 1,
          reason: inspect(reason),
          backoff_ms: backoff
        )

        Process.sleep(backoff)
        deliver(channel, alert, attempt + 1)

      {:error, reason} ->
        Logger.error("Notification delivery permanently failed",
          channel: channel.type,
          alert_id: alert.id,
          attempts: attempt + 1,
          reason: inspect(reason)
        )
    end
  end

  defp build_payload(alert) do
    %{
      alert_id: alert.id,
      severity: alert.severity,
      rule_id: alert.rule_id,
      title: Map.get(alert, :title, "Security Alert"),
      status: alert.status,
      timestamp: DateTime.utc_now() |> DateTime.to_iso8601()
    }
    |> redact_sensitive()
  end

  defp redact_sensitive(payload) do
    Map.drop(payload, [:evidence_raw, :credentials, :tokens, :api_keys])
  end

  defp send_to_channel(%{type: :webhook, url: url}, payload) do
    case Req.post(url, json: payload, receive_timeout: 10_000) do
      {:ok, %{status: status}} when status in 200..299 -> :ok
      {:ok, %{status: status}} -> {:error, {:http_status, status}}
      {:error, reason} -> {:error, reason}
    end
  end

  defp send_to_channel(%{type: :log}, payload) do
    Logger.info("Notification: #{inspect(payload)}")
    :ok
  end

  defp send_to_channel(channel, _payload) do
    {:error, {:unsupported_channel, channel.type}}
  end
end
