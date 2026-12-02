defmodule Haunter.Integrations.Redactor do
  @moduledoc false

  @redacted "[REDACTED]"

  @default_patterns [
    # JWT tokens (three base64url segments separated by dots)
    {~r/eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*/, "JWT token"},
    # JWT tokens without signature (alg:none)
    {~r/eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\./, "JWT token"},
    # Bearer token values in headers
    {~r/Bearer\s+[A-Za-z0-9._~+\/-]+=*/i, "Bearer token"},
    # Authorization header values
    {~r/(Authorization:\s*)(Bearer\s+)?[^\s'"]+/i, {:replace_group, 1}},
    # GitHub PAT tokens
    {~r/gh[ps]_[A-Za-z0-9]{36,}/, "GitHub token"},
    # sk-proj and sk-live API keys
    {~r/sk-(proj|live|test)-[A-Za-z0-9]+/, "API key"},
    # AWS access key IDs
    {~r/AKIA[0-9A-Z]{16}/, "AWS access key"},
    # AWS secret keys (40 chars base64)
    {~r/(?<=[&=\s"':])(?=[A-Za-z0-9\/+=]{40}(?:\s|"|'|$))[A-Za-z0-9\/+=]{40}/, "AWS secret"},
    # Generic API key patterns
    {~r/(api[_-]?key|apikey|api[_-]?secret|api[_-]?token)\s*[:=]\s*['"]?[A-Za-z0-9._~+\/-]{16,}['"]?/i,
     "API key"},
    # Cookie header values
    {~r/(Cookie:\s*)[^\r\n]+/i, {:replace_group, 1}},
    # Set-Cookie header values
    {~r/(Set-Cookie:\s*)[^\r\n]+/i, {:replace_group, 1}},
    # Password values in URLs or params
    {~r/(password|passwd|pwd|secret)\s*[=:]\s*['"]?[^\s&'"]+['"]?/i, "password"},
    # Private keys (full block)
    {~r/-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----[\s\S]*?-----END\s+(RSA\s+)?PRIVATE\s+KEY-----/,
     "private key"},
    # Private key start (partial, no END)
    {~r/-----BEGIN\s+(RSA\s+)?PRIVATE\s+KEY-----[\s\S]+/, "private key"},
    # Basic auth in URLs
    {~r/(https?:\/\/)[^:@\s]+:[^@\s]+@/i, {:replace_group, 1}}
  ]

  @sensitive_keys ~w(authorization token password secret api_key apikey access_token refresh_token cookie session_id passwd pwd)

  @spec redact(nil | String.t()) :: nil | String.t()
  def redact(nil), do: nil
  def redact(""), do: ""

  def redact(text) when is_binary(text) do
    {result, _count} = redact_with_count(text, @default_patterns)
    result
  end

  @spec redact_with_count(nil | String.t(), list()) :: {nil | String.t(), non_neg_integer()}
  def redact_with_count(text, patterns \\ @default_patterns)
  def redact_with_count(nil, _patterns), do: {nil, 0}

  def redact_with_count(text, patterns) when is_binary(text) do
    Enum.reduce(patterns, {text, 0}, fn pattern_def, {current, n} ->
      apply_pattern(current, pattern_def, n)
    end)
  end

  def redact_map(map) when is_map(map) do
    Map.new(map, fn {k, v} ->
      cond do
        sensitive_key?(k) -> {k, @redacted}
        is_map(v) -> {k, redact_map(v)}
        is_binary(v) -> {k, redact(v)}
        is_list(v) -> {k, Enum.map(v, &redact_value/1)}
        true -> {k, v}
      end
    end)
  end

  defp redact_value(v) when is_binary(v), do: redact(v)
  defp redact_value(v) when is_map(v), do: redact_map(v)
  defp redact_value(v), do: v

  defp sensitive_key?(key) when is_binary(key) do
    downcased = String.downcase(key)
    Enum.any?(@sensitive_keys, &String.contains?(downcased, &1))
  end

  defp sensitive_key?(_), do: false

  defp apply_pattern(text, {regex, {:replace_group, group_idx}}, count) do
    case Regex.scan(regex, text, return: :index) do
      [] ->
        {text, count}

      matches ->
        {replaced, match_count} =
          Enum.reduce(Enum.reverse(matches), {text, 0}, fn match_groups, {acc, n} ->
            prefix_indices = Enum.at(match_groups, group_idx)

            if prefix_indices do
              {start, len} = prefix_indices
              {full_start, full_len} = Enum.at(match_groups, 0)
              after_prefix = start + len
              replacement_len = full_start + full_len - after_prefix

              if replacement_len > 0 do
                replaced =
                  binary_part(acc, 0, after_prefix) <>
                    @redacted <>
                    binary_part(
                      acc,
                      after_prefix + replacement_len,
                      byte_size(acc) - after_prefix - replacement_len
                    )

                {replaced, n + 1}
              else
                {acc, n}
              end
            else
              {acc, n}
            end
          end)

        {replaced, count + match_count}
    end
  end

  defp apply_pattern(text, {regex, _label}, count) do
    case Regex.scan(regex, text) do
      [] ->
        {text, count}

      matches ->
        replaced = Regex.replace(regex, text, @redacted)
        {replaced, count + length(matches)}
    end
  end

  @spec redacted_marker() :: String.t()
  def redacted_marker, do: @redacted

  @spec contains_redacted?(String.t()) :: boolean()
  def contains_redacted?(text), do: String.contains?(text, @redacted)
end
