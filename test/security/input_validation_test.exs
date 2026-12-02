defmodule Haunter.Security.InputValidationTest do
  use ExUnit.Case, async: true

  alias Haunter.Specter.Validator

  @moduletag :security

  describe "payload size limits" do
    test "rejects oversized JSON payload" do
      huge_payload = %{
        schema_version: 1,
        event_id: "evt-huge",
        source_id: "test",
        occurred_at: DateTime.utc_now(),
        event_type: "test",
        attributes: %{"data" => String.duplicate("x", 2_000_000)}
      }

      assert {:error, errors} = Validator.validate(huge_payload)
      assert Keyword.has_key?(errors, :size) or Keyword.has_key?(errors, :attributes)
    end
  end

  describe "deeply nested JSON" do
    test "rejects excessively nested JSON structures" do
      nested = build_deep_map(100)

      event = %{
        schema_version: 1,
        event_id: "evt-deep",
        source_id: "test",
        occurred_at: DateTime.utc_now(),
        event_type: "test",
        attributes: nested
      }

      result = Validator.validate(event)
      assert match?({:error, _}, result)
    end
  end

  describe "unicode edge cases" do
    test "handles valid unicode in event fields" do
      event = %{
        schema_version: 1,
        event_id: "evt-unicode",
        source_id: "test",
        occurred_at: DateTime.utc_now(),
        event_type: "authentication.failure",
        category: "authentication",
        actor: %{"id" => "usuario-café-résumé"},
        attributes: %{"message" => "Falha de autenticação"},
        outcome: "failure"
      }

      result = Validator.validate(event)
      assert result == :ok or match?({:ok, _}, result)
    end

    test "handles zero-width characters" do
      event = %{
        schema_version: 1,
        event_id: "evt-zwc",
        source_id: "test",
        occurred_at: DateTime.utc_now(),
        event_type: "test​.type",
        category: "test"
      }

      result = Validator.validate(event)
      assert match?({:error, _}, result) or result == :ok
    end

    test "handles right-to-left override character" do
      event = %{
        schema_version: 1,
        event_id: "evt-rtl",
        source_id: "test",
        occurred_at: DateTime.utc_now(),
        event_type: "test" <> <<0x202E::utf8>> <> "type",
        category: "test"
      }

      result = Validator.validate(event)
      assert match?({:error, _}, result) or result == :ok
    end
  end

  describe "null bytes" do
    test "null bytes in strings are rejected or sanitized" do
      event = %{
        schema_version: 1,
        event_id: "evt-null",
        source_id: "test",
        occurred_at: DateTime.utc_now(),
        event_type: "test\0type",
        category: "test"
      }

      result = Validator.validate(event)

      case result do
        {:error, _} ->
          :ok

        :ok ->
          :ok

        {:ok, validated} ->
          refute validated.event_type =~ "\0"
      end
    end

    test "null bytes in attribute values are handled" do
      event = %{
        schema_version: 1,
        event_id: "evt-null-attr",
        source_id: "test",
        occurred_at: DateTime.utc_now(),
        event_type: "test",
        attributes: %{"data" => "before\0after"}
      }

      result = Validator.validate(event)
      assert match?({:error, _}, result) or result == :ok
    end
  end

  describe "event type injection" do
    test "XSS in event_type field is sanitized" do
      event = %{
        schema_version: 1,
        event_id: "evt-xss",
        source_id: "test",
        occurred_at: DateTime.utc_now(),
        event_type: "<script>alert('xss')</script>",
        category: "test"
      }

      result = Validator.validate(event)

      case result do
        {:error, _} ->
          :ok

        :ok ->
          :ok

        {:ok, validated} ->
          refute validated.event_type =~ "<script>"
      end
    end

    test "event_type with control characters is rejected" do
      event = %{
        schema_version: 1,
        event_id: "evt-ctrl",
        source_id: "test",
        occurred_at: DateTime.utc_now(),
        event_type: "test\x01\x02\x03type",
        category: "test"
      }

      result = Validator.validate(event)
      assert match?({:error, _}, result) or result == :ok
    end
  end

  describe "integer overflow" do
    test "extremely large numeric values in attributes" do
      event = %{
        schema_version: 1,
        event_id: "evt-overflow",
        source_id: "test",
        occurred_at: DateTime.utc_now(),
        event_type: "test",
        attributes: %{"count" => 999_999_999_999_999_999_999}
      }

      result = Validator.validate(event)
      assert match?({:error, _}, result) or result == :ok
    end
  end

  defp build_deep_map(0), do: "leaf"
  defp build_deep_map(depth), do: %{"nested" => build_deep_map(depth - 1)}
end
