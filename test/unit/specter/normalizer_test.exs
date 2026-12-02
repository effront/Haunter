defmodule Haunter.Specter.NormalizerTest do
  use ExUnit.Case, async: true

  alias Haunter.Specter.Normalizer

  import Haunter.Factory

  describe "normalize/1" do
    test "normalizes a valid event map" do
      event = build(:event)
      assert {:ok, normalized} = Normalizer.normalize(event)
      assert normalized.schema_version == 1
      assert normalized.event_id =~ ~r/^evt-/
      assert normalized.event_type == "authentication.failure"
      assert %DateTime{} = normalized.occurred_at
      assert %DateTime{} = normalized.ingested_at
    end

    test "converts Unix timestamp to DateTime" do
      event = build(:event, occurred_at: 1_732_886_400)
      assert {:ok, normalized} = Normalizer.normalize(event)
      assert %DateTime{} = normalized.occurred_at
      assert normalized.occurred_at.year == 2024
    end

    test "converts ISO 8601 string timestamp" do
      event = build(:event, occurred_at: "2026-11-29T12:00:00Z")
      assert {:ok, normalized} = Normalizer.normalize(event)
      assert %DateTime{} = normalized.occurred_at
    end

    test "rejects event with missing required field event_type" do
      event = build(:event) |> Map.delete(:event_type)
      assert {:error, %{field: :event_type}} = Normalizer.normalize(event)
    end

    test "rejects event with missing required field source_id" do
      event = build(:event) |> Map.delete(:source_id)
      assert {:error, %{field: :source_id}} = Normalizer.normalize(event)
    end

    test "rejects event with missing required field occurred_at" do
      event = build(:event) |> Map.delete(:occurred_at)
      assert {:error, %{field: :occurred_at}} = Normalizer.normalize(event)
    end

    test "rejects oversized event exceeding max_message_size" do
      giant_attrs = %{"data" => String.duplicate("x", 2_000_000)}
      event = build(:event, attributes: giant_attrs)
      assert {:error, :oversized} = Normalizer.normalize(event)
    end

    test "handles null/missing optional fields gracefully" do
      event = build(:event, raw_ref: nil, tags: nil, asset_id: nil)
      assert {:ok, normalized} = Normalizer.normalize(event)
      assert is_nil(normalized.raw_ref)
    end

    test "invalid datetime format returns error" do
      event = build(:event, occurred_at: "not-a-date")
      assert {:error, %{field: :occurred_at}} = Normalizer.normalize(event)
    end

    test "generates idempotency key from source_id and source_event_id" do
      event = build(:event, source_id: "src-1", source_event_id: "ev-1")
      assert {:ok, normalized} = Normalizer.normalize(event)
      assert normalized.idempotency_key == "src-1:ev-1"
    end

    test "falls back to content hash when source_event_id is nil" do
      event = build(:event, source_event_id: nil)
      assert {:ok, normalized} = Normalizer.normalize(event)
      assert normalized.idempotency_key =~ ~r/^hash:/
    end

    test "content hash idempotency key is deterministic" do
      event =
        build(:event,
          source_event_id: nil,
          event_id: "fixed",
          occurred_at: ~U[2026-01-01 00:00:00Z]
        )

      assert {:ok, n1} = Normalizer.normalize(event)
      assert {:ok, n2} = Normalizer.normalize(event)
      assert n1.idempotency_key == n2.idempotency_key
    end

    test "ensures all timestamps are in UTC" do
      event = build(:event, occurred_at: "2026-11-29T12:00:00+05:00")
      assert {:ok, normalized} = Normalizer.normalize(event)
      assert normalized.occurred_at.utc_offset == 0
    end
  end

  describe "redact/1" do
    test "redacts Bearer tokens in evidence fields" do
      event = build(:event, attributes: %{"evidence" => "Bearer eyJhbGciOiJIUzI1NiJ9.secret.sig"})
      assert {:ok, normalized} = Normalizer.normalize(event)
      refute normalized.attributes["evidence"] =~ "eyJhbGciOiJIUzI1NiJ9"
      assert normalized.attributes["evidence"] =~ "[REDACTED]"
    end

    test "redacts password values" do
      event = build(:event, attributes: %{"password" => "supersecret123"})
      assert {:ok, normalized} = Normalizer.normalize(event)
      assert normalized.attributes["password"] == "[REDACTED]"
    end

    test "redacts Authorization header values" do
      event =
        build(:event, attributes: %{"headers" => %{"Authorization" => "Basic dXNlcjpwYXNz"}})

      assert {:ok, normalized} = Normalizer.normalize(event)
      assert normalized.attributes["headers"]["Authorization"] == "[REDACTED]"
    end
  end
end
