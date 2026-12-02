defmodule Haunter.Security.RedactionTest do
  use ExUnit.Case, async: true

  alias Haunter.Integrations.Redactor

  @moduletag :security

  @canary_secrets [
    "Bearer eyJhbGciOiJIUzI1NiJ9.eyJ0ZXN0IjoiY2FuYXJ5In0.canary_signature",
    "AKIACANARYKEY12345678",
    "sk-proj-canary-secret-key-do-not-leak",
    "ghp_canaryTokenForGitHub1234567890ab",
    "password=canary_secret_password_12345",
    "Cookie: session=canary_session_token_xyz",
    "api_key=canary-api-key-should-not-appear",
    "AWS_SECRET_ACCESS_KEY=canarySecretKey/ABCDEFGHIJKLMNOPQR"
  ]

  describe "canary secret detection" do
    test "all canary secrets are redacted from text" do
      for secret <- @canary_secrets do
        result = Redactor.redact("Data: #{secret} end")

        refute result =~ extract_sensitive_part(secret),
               "Secret leaked: #{secret} -> #{result}"
      end
    end

    test "canary secrets in nested map are fully redacted" do
      nested = %{
        "level1" => %{
          "level2" => %{
            "data" => Enum.join(@canary_secrets, " | ")
          }
        }
      }

      result = Redactor.redact_map(nested)
      encoded = Jason.encode!(result)

      for secret <- @canary_secrets do
        refute encoded =~ extract_sensitive_part(secret),
               "Secret leaked in nested map: #{extract_sensitive_part(secret)}"
      end
    end
  end

  describe "OWASP sensitive data patterns" do
    @owasp_patterns [
      {"SSN", "123-45-6789"},
      {"Credit card (Visa)", "4111111111111111"},
      {"Credit card (MC)", "5500000000000004"},
      {"Private key header", "-----BEGIN RSA PRIVATE KEY-----"},
      {"Basic Auth", "Authorization: Basic dXNlcjpwYXNzd29yZA=="},
      {"Connection string", "postgresql://user:password@host:5432/db"},
      {"Redis URL", "redis://:secretpass@localhost:6379"}
    ]

    for {name, pattern} <- @owasp_patterns do
      test "redacts #{name} pattern" do
        result = Redactor.redact("Found: #{unquote(pattern)}")

        refute result =~ unquote(pattern),
               "OWASP pattern '#{unquote(name)}' not redacted"
      end
    end
  end

  describe "redacted output is still parseable" do
    test "redacted JSON remains valid JSON" do
      input = %{
        "headers" => %{"Authorization" => "Bearer secret123"},
        "body" => %{"password" => "s3cret", "data" => "safe value"}
      }

      result = Redactor.redact_map(input)
      assert {:ok, _} = Jason.encode(result)
    end

    test "redacted strings maintain structure" do
      input = "Key: Bearer abc123 and Cookie: session=xyz"
      result = Redactor.redact(input)
      assert result =~ "Key:" or result =~ "[REDACTED]"
      assert is_binary(result)
    end
  end

  describe "edge cases" do
    test "extremely long token strings" do
      long_token = String.duplicate("a", 10_000)
      input = "Bearer #{long_token}"
      result = Redactor.redact(input)
      refute result =~ long_token
    end

    test "unicode content with embedded secrets" do
      input = "Dados: Bearer secret123 - Descrição com acentos: café résumé"
      result = Redactor.redact(input)
      refute result =~ "secret123"
      assert result =~ "café" or result =~ "Dados"
    end

    test "binary content does not crash redactor" do
      binary = <<0, 1, 2, 3, 255, 254, 253>>
      result = Redactor.redact(binary)
      assert is_binary(result) or is_nil(result)
    end
  end

  defp extract_sensitive_part(secret) do
    cond do
      secret =~ "Bearer " ->
        String.replace(secret, "Bearer ", "") |> String.split(".") |> hd()

      secret =~ "AKIA" ->
        "AKIA"

      secret =~ "sk-proj-" ->
        "sk-proj-"

      secret =~ "ghp_" ->
        "ghp_"

      secret =~ "password=" ->
        String.split(secret, "=") |> List.last()

      secret =~ "session=" ->
        String.split(secret, "session=") |> List.last()

      secret =~ "api_key=" ->
        String.split(secret, "=") |> List.last()

      secret =~ "SECRET_ACCESS_KEY=" ->
        String.split(secret, "=") |> List.last() |> String.slice(0..10)

      true ->
        secret
    end
  end
end
