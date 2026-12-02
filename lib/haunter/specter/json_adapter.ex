defmodule Haunter.Specter.JsonAdapter do
  @behaviour Haunter.Specter.Adapter

  @default_batch_size 500
  @default_max_message_size 1_048_576

  @impl true
  def validate_config(config) do
    with :ok <- validate_path(config),
         :ok <- validate_format(config) do
      :ok
    end
  end

  @impl true
  def read_events(config, checkpoint) do
    path = Map.fetch!(config, :path)
    format = Map.get(config, :format, :auto)
    batch_size = Map.get(config, :batch_size, @default_batch_size)
    max_size = Map.get(config, :max_message_size, @default_max_message_size)
    offset = checkpoint_offset(checkpoint)

    resolved_format = resolve_format(format, path)

    case resolved_format do
      :ndjson -> read_ndjson(path, offset, batch_size, max_size)
      :json -> read_json(path, offset, batch_size, max_size)
      {:error, _} = err -> err
    end
  end

  @impl true
  def health(config) do
    path = Map.fetch!(config, :path)

    if File.exists?(path) do
      :ok
    else
      {:error, {:file_not_found, path}}
    end
  end

  defp validate_path(%{path: path}) when is_binary(path), do: :ok
  defp validate_path(_), do: {:error, :missing_path}

  defp validate_format(%{format: f}) when f in [:json, :ndjson, :auto], do: :ok
  defp validate_format(%{format: f}), do: {:error, {:invalid_format, f}}
  defp validate_format(_), do: :ok

  defp checkpoint_offset(nil), do: 0
  defp checkpoint_offset(%{offset: offset}), do: offset
  defp checkpoint_offset(offset) when is_integer(offset), do: offset

  defp resolve_format(:auto, path) do
    cond do
      String.ends_with?(path, ".ndjson") -> :ndjson
      String.ends_with?(path, ".jsonl") -> :ndjson
      String.ends_with?(path, ".json") -> detect_json_format(path)
      true -> :ndjson
    end
  end

  defp resolve_format(format, _path), do: format

  defp detect_json_format(path) do
    case File.open(path, [:read, :utf8]) do
      {:ok, device} ->
        result =
          case read_first_nonblank(device) do
            "[" -> :json
            "{" -> :ndjson
            _ -> :ndjson
          end

        File.close(device)
        result

      {:error, reason} ->
        {:error, {:file_open_failed, reason}}
    end
  end

  defp read_first_nonblank(device) do
    case IO.read(device, 1) do
      :eof -> ""
      {:error, _} -> ""
      char when char in [" ", "\n", "\r", "\t"] -> read_first_nonblank(device)
      char -> char
    end
  end

  defp read_ndjson(path, offset, batch_size, max_size) do
    case File.open(path, [:read, :utf8]) do
      {:ok, device} ->
        if offset > 0, do: :file.position(device, offset)

        {events, quarantined, new_offset} =
          read_ndjson_lines(device, offset, batch_size, max_size, [], [])

        File.close(device)
        events_with_quarantine = attach_quarantine(events, quarantined)
        {:ok, events_with_quarantine, %{offset: new_offset}}

      {:error, reason} ->
        {:error, {:file_open_failed, reason}}
    end
  end

  defp read_ndjson_lines(_device, offset, 0, _max_size, events, quarantined) do
    {Enum.reverse(events), Enum.reverse(quarantined), offset}
  end

  defp read_ndjson_lines(device, offset, remaining, max_size, events, quarantined) do
    case IO.read(device, :line) do
      :eof ->
        {Enum.reverse(events), Enum.reverse(quarantined), offset}

      {:error, reason} ->
        {Enum.reverse(events), Enum.reverse([{offset, {:read_error, reason}} | quarantined]),
         offset}

      line ->
        line_bytes = byte_size(line)
        new_offset = offset + line_bytes
        trimmed = String.trim(line)

        cond do
          trimmed == "" ->
            read_ndjson_lines(device, new_offset, remaining, max_size, events, quarantined)

          line_bytes > max_size ->
            q = {offset, {:oversized, line_bytes}}
            read_ndjson_lines(device, new_offset, remaining, max_size, events, [q | quarantined])

          true ->
            case Jason.decode(trimmed) do
              {:ok, %{} = map} ->
                read_ndjson_lines(
                  device,
                  new_offset,
                  remaining - 1,
                  max_size,
                  [map | events],
                  quarantined
                )

              {:ok, _} ->
                q = {offset, :not_an_object}

                read_ndjson_lines(device, new_offset, remaining, max_size, events, [
                  q | quarantined
                ])

              {:error, reason} ->
                q = {offset, {:parse_error, reason}}

                read_ndjson_lines(device, new_offset, remaining, max_size, events, [
                  q | quarantined
                ])
            end
        end
    end
  end

  defp read_json(path, offset, batch_size, max_size) do
    case File.read(path) do
      {:ok, content} ->
        case Jason.decode(content) do
          {:ok, records} when is_list(records) ->
            {events, quarantined} =
              records
              |> Enum.drop(offset)
              |> Enum.take(batch_size)
              |> Enum.with_index(offset)
              |> Enum.reduce({[], []}, fn {record, idx}, {evts, qs} ->
                encoded_size = byte_size(Jason.encode!(record))

                cond do
                  not is_map(record) ->
                    {evts, [{idx, :not_an_object} | qs]}

                  encoded_size > max_size ->
                    {evts, [{idx, {:oversized, encoded_size}} | qs]}

                  true ->
                    {[record | evts], qs}
                end
              end)

            new_offset = offset + batch_size

            events_with_quarantine =
              attach_quarantine(Enum.reverse(events), Enum.reverse(quarantined))

            {:ok, events_with_quarantine, %{offset: new_offset}}

          {:ok, %{} = single} ->
            if offset > 0 do
              {:ok, [], %{offset: offset}}
            else
              {:ok, [single], %{offset: 1}}
            end

          {:error, reason} ->
            {:error, {:parse_error, reason}}
        end

      {:error, reason} ->
        {:error, {:file_read_failed, reason}}
    end
  end

  defp attach_quarantine(events, []), do: events

  defp attach_quarantine(events, quarantined) do
    :telemetry.execute(
      [:haunter, :specter, :quarantine],
      %{count: length(quarantined)},
      %{reasons: quarantined}
    )

    events
  end
end
