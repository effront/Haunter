defmodule Haunter.Integrations.RedactorTest do
  use ExUnit.Case, async: true

  alias Haunter.Integrations.Redactor

  describe "redact/1" do
    test "redacts Bearer token" do
      input = "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig"
      result = Redactor.redact(input)
      refute result =~ "eyJhbGciOiJIUzI1NiJ9"
      assert result =~ "[REDACTED]"
    end

    test "redacts JWT token (eyJ... pattern)" do
      input =
        "Token found: eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

      result = Redactor.redact(input)
      refute result =~ "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
      assert result =~ "[REDACTED]"
    end

    test "redacts sk-proj and sk-live API keys" do
      for key <- ["sk-proj-abc123def456", "sk-live-xyz789"] do
        result = Redactor.redact("Found: #{key}")
        refute result =~ key
      end
    end

    test "redacts api_key= with long value" do
      result = Redactor.redact("Found: api_key=abcdef1234567890abcdef1234567890")
      refute result =~ "abcdef1234567890abcdef1234567890"
    end

    test "redacts Authorization header values" do
      result = Redactor.redact("Authorization: Bearer token123longvalue")
      refute result =~ "token123longvalue"
      assert result =~ "[REDACTED]"
    end

    test "redacts Cookie header values" do
      input = "Cookie: session=abc123secret; csrf=def456"
      result = Redactor.redact(input)
      refute result =~ "abc123secret"
    end

    test "redacts password values in param format" do
      result = Redactor.redact("password=supersecret")
      refute result =~ "supersecret"
    end

    test "redacts password values in config format" do
      result = Redactor.redact("password: supersecret")
      refute result =~ "supersecret"
    end

    test "redacts AWS access key (AKIA... pattern)" do
      input = "AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE"
      result = Redactor.redact(input)
      refute result =~ "AKIAIOSFODNN7EXAMPLE"
    end

    test "already redacted text is unchanged (idempotent)" do
      input = "Token: [REDACTED]"
      result = Redactor.redact(input)
      assert result == input
    end

    test "mixed content handles partial redaction" do
      input = "Normal text. Token: Bearer secrettoken123long. More text."
      result = Redactor.redact(input)
      assert result =~ "Normal text"
      assert result =~ "More text"
      refute result =~ "secrettoken123long"
    end

    test "empty string returns empty string" do
      assert Redactor.redact("") == ""
    end

    test "nil input returns nil" do
      assert Redactor.redact(nil) == nil
    end

    test "redacts GitHub personal access tokens" do
      input = "token: ghp_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
      result = Redactor.redact(input)
      refute result =~ "ghp_"
    end

    test "redacts private keys (PEM)" do
      input = "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEA0Z3VS5JJcds3xfn/ygWep"
      result = Redactor.redact(input)
      refute result =~ "MIIEowIBAAKCAQEA"
    end
  end

  describe "redact_with_count/1" do
    test "returns count of redactions" do
      input = "Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig and AKIAIOSFODNN7EXAMPLE"
      {result, count} = Redactor.redact_with_count(input)
      assert count >= 2
      assert result =~ "[REDACTED]"
    end

    test "returns 0 for clean text" do
      {result, count} = Redactor.redact_with_count("no secrets here")
      assert count == 0
      assert result == "no secrets here"
    end

    test "handles nil" do
      assert {nil, 0} = Redactor.redact_with_count(nil)
    end
  end

  describe "redact_map/1" do
    test "redacts sensitive keys by name" do
      input = %{
        "password" => "mypassword",
        "safe" => "clean value"
      }

      result = Redactor.redact_map(input)
      assert result["password"] == "[REDACTED]"
      assert result["safe"] == "clean value"
    end

    test "recursively redacts nested maps" do
      input = %{
        "headers" => %{
          "Authorization" => "Bearer secrettoken123long"
        },
        "body" => %{
          "password" => "mypassword"
        }
      }

      result = Redactor.redact_map(input)
      assert result["body"]["password"] == "[REDACTED]"
      refute result["headers"]["Authorization"] =~ "secrettoken123long"
    end
  end

  describe "helpers" do
    test "redacted_marker/0 returns marker" do
      assert Redactor.redacted_marker() == "[REDACTED]"
    end

    test "contains_redacted?/1 detects redacted text" do
      assert Redactor.contains_redacted?("some [REDACTED] text")
      refute Redactor.contains_redacted?("clean text")
    end
  end
end
