defmodule Haunter.Integrations.AnarCryAdapter do
  @moduledoc false

  alias Haunter.Integrations.{Redactor, SarifParser}

  @valid_severities ~w(critical high medium low info)
  @max_file_size 500_000_000

  defmodule Finding do
    @moduledoc false
    defstruct [
      :module,
      :endpoint,
      :title,
      :severity,
      :evidence,
      :impact,
      :reproduction,
      :recommendation,
      :cwe_id,
      :cwe_title,
      :cvss_vector,
      :cvss_score,
      :dedup_key,
      :host,
      :extracted_host,
      :redaction_count,
      :source_tool,
      :source_version,
      :validation_status,
      :exploit_evidence
    ]
  end

  @spec import_file(String.t(), keyword()) ::
          {:ok,
           %{
             findings: list(Finding.t()),
             hosts: MapSet.t(),
             redacted: non_neg_integer(),
             duplicates: non_neg_integer(),
             errors: list()
           }}
          | {:error, term()}
  def import_file(path, opts \\ []) do
    with :ok <- validate_file(path),
         {:ok, content} <- File.read(path),
         {:ok, data} <- Jason.decode(content) do
      if SarifParser.sarif?(data) do
        import_sarif(data, opts)
      else
        import_native(data, opts)
      end
    else
      {:error, %Jason.DecodeError{} = e} -> {:error, {:json_parse_error, Exception.message(e)}}
      {:error, reason} -> {:error, reason}
    end
  end

  def parse_native_json(findings) when is_list(findings) do
    {parsed, _seen, _redacted, _dupes, _errors} =
      Enum.reduce(findings, {[], MapSet.new(), 0, 0, []}, fn raw,
                                                             {acc, seen, redacted, dup_count,
                                                              errs} ->
        case parse_native_finding(raw) do
          {:ok, finding} ->
            if MapSet.member?(seen, finding.dedup_key) do
              {acc, seen, redacted, dup_count + 1, errs}
            else
              {[finding | acc], MapSet.put(seen, finding.dedup_key),
               redacted + (finding.redaction_count || 0), dup_count, errs}
            end

          {:error, reason} ->
            {acc, seen, redacted, dup_count, [{:finding_error, reason, raw} | errs]}
        end
      end)

    {:ok, Enum.reverse(parsed)}
  end

  def parse_sarif(sarif) when is_map(sarif) do
    case SarifParser.parse(sarif) do
      {:ok, sarif_findings} ->
        parsed =
          Enum.map(sarif_findings, fn sf ->
            {evidence, ev_count} = Redactor.redact_with_count(sf.evidence)
            {reproduction, rep_count} = Redactor.redact_with_count(sf.reproduction)
            host = extract_host(sf.endpoint)

            %Finding{
              module: sf.module,
              endpoint: sf.endpoint,
              title: sf.title,
              severity: sf.severity,
              evidence: evidence,
              impact: sf.impact,
              reproduction: reproduction,
              recommendation: sf.recommendation,
              cwe_id: sf.cwe_id,
              cwe_title: sf.cwe_title,
              cvss_vector: sf.cvss_vector,
              cvss_score: sf.cvss_score,
              dedup_key: build_dedup_key(sf.module || "", sf.endpoint || "", sf.title || ""),
              host: host,
              extracted_host: host,
              redaction_count: ev_count + rep_count,
              source_tool: sf.tool_name || "AnarCry",
              source_version: sf.tool_version
            }
          end)

        {:ok, parsed}

      {:error, reason} ->
        {:error, reason}
    end
  end

  def parse_sarif_with_meta(sarif) when is_map(sarif) do
    case parse_sarif(sarif) do
      {:ok, parsed} ->
        tool_name = get_in(sarif, ["runs", Access.at(0), "tool", "driver", "name"])
        tool_version = get_in(sarif, ["runs", Access.at(0), "tool", "driver", "version"])

        metadata = %{
          tool_name: tool_name,
          tool_version: tool_version,
          finding_count: length(parsed)
        }

        {:ok, parsed, metadata}

      {:error, reason} ->
        {:error, reason}
    end
  end

  @spec parse_native_finding(map()) :: {:ok, Finding.t()} | {:error, term()}
  def parse_native_finding(raw) when is_map(raw) do
    with {:ok, module} <- require_string(raw, "module"),
         {:ok, endpoint} <- require_string(raw, "endpoint"),
         {:ok, title} <- require_string(raw, "title"),
         {:ok, severity} <- extract_severity(raw) do
      {evidence, ev_count} = Redactor.redact_with_count(Map.get(raw, "evidence"))
      {reproduction, rep_count} = Redactor.redact_with_count(Map.get(raw, "reproduction"))

      host = extract_host(endpoint)

      finding = %Finding{
        module: module,
        endpoint: endpoint,
        title: title,
        severity: severity,
        evidence: evidence,
        impact: Map.get(raw, "impact"),
        reproduction: reproduction,
        recommendation: Map.get(raw, "recommendation"),
        cwe_id: get_nullable_string(raw, "cweId"),
        cwe_title: get_nullable_string(raw, "cweTitle"),
        cvss_vector: get_nullable_string(raw, "cvssVector"),
        cvss_score: normalize_score(Map.get(raw, "cvssScore")),
        dedup_key: build_dedup_key(module, endpoint, title),
        host: host,
        extracted_host: host,
        redaction_count: ev_count + rep_count,
        source_tool: "AnarCry",
        source_version: nil,
        validation_status: get_nullable_string(raw, "validationStatus"),
        exploit_evidence: get_nullable_string(raw, "exploitEvidence")
      }

      {:ok, finding}
    end
  end

  def parse_native_finding(_), do: {:error, :invalid_finding}

  @spec build_dedup_key(String.t(), String.t(), String.t()) :: String.t()
  def build_dedup_key(module, endpoint, title) do
    "#{module}|#{endpoint}|#{title}"
  end

  @spec extract_host(String.t() | nil) :: String.t() | nil
  def extract_host(nil), do: nil

  def extract_host(endpoint) when is_binary(endpoint) do
    case URI.parse(endpoint) do
      %URI{host: host} when is_binary(host) and host != "" -> host
      _ -> nil
    end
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

  defp import_native(findings, opts) when is_list(findings) do
    import_native(%{"findings" => findings, "version" => Keyword.get(opts, :version)}, opts)
  end

  defp import_native(%{"findings" => findings} = data, _opts) when is_list(findings) do
    tool_version = Map.get(data, "version")

    {parsed, _seen_keys, total_redacted, dupes, errors} =
      Enum.reduce(findings, {[], MapSet.new(), 0, 0, []}, fn raw,
                                                             {acc, seen, redacted, dup_count,
                                                              errs} ->
        case parse_native_finding(raw) do
          {:ok, finding} ->
            finding = %{finding | source_version: tool_version}

            if MapSet.member?(seen, finding.dedup_key) do
              {acc, seen, redacted, dup_count + 1, errs}
            else
              {[finding | acc], MapSet.put(seen, finding.dedup_key),
               redacted + finding.redaction_count, dup_count, errs}
            end

          {:error, reason} ->
            {acc, seen, redacted, dup_count, [{:finding_error, reason, raw} | errs]}
        end
      end)

    hosts =
      parsed
      |> Enum.map(& &1.host)
      |> Enum.reject(&is_nil/1)
      |> MapSet.new()

    {:ok,
     %{
       findings: Enum.reverse(parsed),
       hosts: hosts,
       redacted: total_redacted,
       duplicates: dupes,
       errors: Enum.reverse(errors)
     }}
  end

  defp import_native(_, _), do: {:error, :missing_findings_array}

  defp import_sarif(data, _opts) do
    case SarifParser.parse(data) do
      {:ok, sarif_findings} ->
        {parsed, _seen_keys, total_redacted, dupes} =
          Enum.reduce(sarif_findings, {[], MapSet.new(), 0, 0}, fn sf,
                                                                   {acc, seen, redacted,
                                                                    dup_count} ->
            {evidence, ev_count} = Redactor.redact_with_count(sf.evidence)
            {reproduction, rep_count} = Redactor.redact_with_count(sf.reproduction)

            finding = %Finding{
              module: sf.module,
              endpoint: sf.endpoint,
              title: sf.title,
              severity: sf.severity,
              evidence: evidence,
              impact: sf.impact,
              reproduction: reproduction,
              recommendation: sf.recommendation,
              cwe_id: sf.cwe_id,
              cwe_title: sf.cwe_title,
              cvss_vector: sf.cvss_vector,
              cvss_score: sf.cvss_score,
              dedup_key: build_dedup_key(sf.module || "", sf.endpoint || "", sf.title || ""),
              host: extract_host(sf.endpoint),
              redaction_count: ev_count + rep_count,
              source_tool: sf.tool_name || "AnarCry",
              source_version: sf.tool_version
            }

            if MapSet.member?(seen, finding.dedup_key) do
              {acc, seen, redacted, dup_count + 1}
            else
              {[finding | acc], MapSet.put(seen, finding.dedup_key),
               redacted + finding.redaction_count, dup_count}
            end
          end)

        hosts =
          parsed
          |> Enum.map(& &1.host)
          |> Enum.reject(&is_nil/1)
          |> MapSet.new()

        {:ok,
         %{
           findings: Enum.reverse(parsed),
           hosts: hosts,
           redacted: total_redacted,
           duplicates: dupes,
           errors: []
         }}

      {:error, reason} ->
        {:error, reason}
    end
  end

  defp require_string(map, key) do
    case Map.get(map, key) do
      v when is_binary(v) and v != "" -> {:ok, v}
      _ -> {:error, {:missing_field, key}}
    end
  end

  defp extract_severity(map) do
    case Map.get(map, "severity") do
      nil ->
        {:error, :missing_severity}

      s when is_binary(s) ->
        downcased = String.downcase(s)

        if downcased in @valid_severities do
          {:ok, downcased}
        else
          {:error, {:invalid_severity, s}}
        end
    end
  end

  defp get_nullable_string(map, key) do
    case Map.get(map, key) do
      v when is_binary(v) and v != "" -> v
      _ -> nil
    end
  end

  defp normalize_score(nil), do: nil
  defp normalize_score(score) when is_number(score), do: score / 1.0
  defp normalize_score(_), do: nil
end
