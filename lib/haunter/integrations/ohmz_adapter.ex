defmodule Haunter.Integrations.OhmZAdapter do
  @moduledoc false

  alias Haunter.Integrations.OhmZAdapter.ScanRecord

  @valid_statuses ~w(open closed filtered)
  @valid_protocols ~w(tcp udp sctp)
  @max_file_size 500_000_000

  defmodule ScanRecord do
    @moduledoc false
    @enforce_keys [:ip, :port, :protocol, :status, :rtt_us, :timestamp]
    defstruct [
      :ip,
      :port,
      :protocol,
      :status,
      :service,
      :version,
      :extra,
      :tls,
      :scripts,
      :rtt_us,
      :timestamp
    ]
  end

  defmodule AssetObservation do
    @moduledoc false
    defstruct [
      :ip,
      :port,
      :protocol,
      :status,
      :service,
      :version,
      :extra,
      :tls,
      :scripts,
      :rtt_us,
      :observed_at,
      :raw_record
    ]
  end

  @spec import_file(String.t(), keyword()) ::
          {:ok, %{observations: non_neg_integer(), assets: MapSet.t(), errors: list()}}
          | {:error, term()}
  def import_file(path, opts \\ []) do
    with :ok <- validate_file(path),
         {:ok, format} <- detect_format(path) do
      case format do
        :json -> import_json(path, opts)
        :ndjson -> import_ndjson(path, opts)
      end
    end
  end

  @spec parse_scan_record(map()) :: {:ok, ScanRecord.t()} | {:error, term()}
  def parse_scan_record(record) when is_map(record) do
    with {:ok, ip} <- extract_ip(record),
         {:ok, port} <- extract_port(record),
         {:ok, protocol} <- extract_protocol(record),
         {:ok, status} <- extract_status(record),
         {:ok, rtt_us} <- extract_rtt(record),
         {:ok, timestamp} <- extract_timestamp(record) do
      {:ok,
       %ScanRecord{
         ip: ip,
         port: port,
         protocol: protocol,
         status: status,
         service: get_optional_string(record, "service"),
         version: get_optional_string(record, "version"),
         extra: get_optional_string(record, "extra"),
         tls: Map.get(record, "tls", false) == true,
         scripts: get_optional_string(record, "scripts"),
         rtt_us: rtt_us,
         timestamp: timestamp
       }}
    end
  end

  def parse_scan_record(_), do: {:error, :invalid_record}

  @spec to_observation(ScanRecord.t()) :: AssetObservation.t()
  def to_observation(%ScanRecord{} = rec) do
    %AssetObservation{
      ip: rec.ip,
      port: rec.port,
      protocol: rec.protocol,
      status: rec.status,
      service: rec.service,
      version: rec.version,
      extra: rec.extra,
      tls: rec.tls,
      scripts: parse_scripts(rec.scripts),
      rtt_us: rec.rtt_us,
      observed_at: timestamp_to_datetime(rec.timestamp),
      raw_record: rec
    }
  end

  @spec normalize_ip(integer() | String.t()) :: {:ok, String.t()} | {:error, term()}
  def normalize_ip(ip) when is_integer(ip) and ip >= 0 and ip <= 0xFFFFFFFF do
    a = Bitwise.band(Bitwise.bsr(ip, 24), 0xFF)
    b = Bitwise.band(Bitwise.bsr(ip, 16), 0xFF)
    c = Bitwise.band(Bitwise.bsr(ip, 8), 0xFF)
    d = Bitwise.band(ip, 0xFF)
    {:ok, "#{a}.#{b}.#{c}.#{d}"}
  end

  def normalize_ip(ip) when is_binary(ip) do
    case :inet.parse_address(String.to_charlist(ip)) do
      {:ok, _} -> {:ok, ip}
      {:error, _} -> {:error, {:invalid_ip, ip}}
    end
  end

  def normalize_ip(ip), do: {:error, {:invalid_ip, ip}}

  @spec parse_scripts(nil | String.t()) :: list(map())
  def parse_scripts(nil), do: []
  def parse_scripts(""), do: []

  def parse_scripts(scripts_str) when is_binary(scripts_str) do
    scripts_str
    |> String.split(" | ")
    |> Enum.map(fn segment ->
      case String.split(segment, ": ", parts: 2) do
        [name, result] -> %{name: String.trim(name), result: String.trim(result)}
        [raw] -> %{name: String.trim(raw), result: nil}
      end
    end)
    |> Enum.reject(fn %{name: name} -> name == "" end)
  end

  # -- Private -----------------------------------------------------------------

  defp validate_file(path) do
    case File.stat(path) do
      {:ok, %{size: size}} when size > @max_file_size ->
        {:error, {:file_too_large, size}}

      {:ok, %{size: 0}} ->
        {:error, :empty_file}

      {:ok, _} ->
        :ok

      {:error, reason} ->
        {:error, {:file_error, reason}}
    end
  end

  defp detect_format(path) do
    case File.open(path, [:read, :utf8]) do
      {:ok, file} ->
        first_char = IO.read(file, 1)
        File.close(file)

        case first_char do
          "[" -> {:ok, :json}
          "{" -> {:ok, :ndjson}
          _ -> {:error, :unknown_format}
        end

      {:error, reason} ->
        {:error, {:file_error, reason}}
    end
  end

  defp import_json(path, _opts) do
    with {:ok, content} <- File.read(path),
         {:ok, records} when is_list(records) <- Jason.decode(content) do
      process_records(records)
    else
      {:ok, _} -> {:error, :expected_array}
      {:error, %Jason.DecodeError{} = e} -> {:error, {:json_parse_error, Exception.message(e)}}
      {:error, reason} -> {:error, reason}
    end
  end

  defp import_ndjson(path, _opts) do
    path
    |> File.stream!([], :line)
    |> Stream.map(&String.trim/1)
    |> Stream.reject(&(&1 == ""))
    |> Stream.map(fn line -> Jason.decode(line) end)
    |> Enum.reduce({[], MapSet.new(), []}, fn
      {:ok, record}, {obs, ips, errs} ->
        case parse_scan_record(record) do
          {:ok, scan_rec} ->
            observation = to_observation(scan_rec)
            {[observation | obs], MapSet.put(ips, observation.ip), errs}

          {:error, reason} ->
            {obs, ips, [{:parse_error, reason} | errs]}
        end

      {:error, reason}, {obs, ips, errs} ->
        {obs, ips, [{:json_error, reason} | errs]}
    end)
    |> then(fn {obs, ips, errs} ->
      {:ok,
       %{
         observations: length(obs),
         assets: ips,
         errors: Enum.reverse(errs)
       }}
    end)
  end

  defp process_records(records) do
    {obs, ips, errs} =
      Enum.reduce(records, {[], MapSet.new(), []}, fn record, {obs, ips, errs} ->
        case parse_scan_record(record) do
          {:ok, scan_rec} ->
            observation = to_observation(scan_rec)
            {[observation | obs], MapSet.put(ips, observation.ip), errs}

          {:error, reason} ->
            {obs, ips, [{:parse_error, reason, record} | errs]}
        end
      end)

    {:ok,
     %{
       observations: length(obs),
       assets: ips,
       errors: Enum.reverse(errs)
     }}
  end

  defp extract_ip(%{"ip" => ip}) when is_integer(ip), do: normalize_ip(ip)
  defp extract_ip(%{"ip" => ip}) when is_binary(ip), do: normalize_ip(ip)
  defp extract_ip(_), do: {:error, :missing_ip}

  defp extract_port(%{"port" => port}) when is_integer(port) and port >= 0 and port <= 65535,
    do: {:ok, port}

  defp extract_port(%{"port" => _}), do: {:error, :invalid_port}
  defp extract_port(_), do: {:error, :missing_port}

  defp extract_protocol(%{"protocol" => p}) when p in @valid_protocols, do: {:ok, p}
  defp extract_protocol(%{"protocol" => p}), do: {:error, {:invalid_protocol, p}}
  defp extract_protocol(_), do: {:error, :missing_protocol}

  defp extract_status(%{"status" => s}) when s in @valid_statuses, do: {:ok, s}
  defp extract_status(%{"status" => s}), do: {:error, {:invalid_status, s}}
  defp extract_status(_), do: {:error, :missing_status}

  defp extract_rtt(%{"rtt_us" => rtt}) when is_integer(rtt) and rtt >= 0, do: {:ok, rtt}
  defp extract_rtt(%{"rtt_us" => _}), do: {:error, :invalid_rtt}
  defp extract_rtt(_), do: {:error, :missing_rtt}

  defp extract_timestamp(%{"timestamp" => ts}) when is_integer(ts), do: {:ok, ts}
  defp extract_timestamp(%{"timestamp" => _}), do: {:error, :invalid_timestamp}
  defp extract_timestamp(_), do: {:error, :missing_timestamp}

  defp get_optional_string(map, key) do
    case Map.get(map, key) do
      v when is_binary(v) and v != "" -> v
      _ -> nil
    end
  end

  defp timestamp_to_datetime(ts) when is_integer(ts) do
    DateTime.from_unix!(ts)
  end
end
