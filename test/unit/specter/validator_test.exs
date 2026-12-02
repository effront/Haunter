defmodule Haunter.Specter.ValidatorTest do
  use ExUnit.Case, async: true

  alias Haunter.Specter.Validator

  import Haunter.Factory

  describe "validate/1" do
    test "valid event passes validation" do
      event = build(:event)
      assert :ok = Validator.validate(event)
    end

    test "missing schema_version fails" do
      event = build(:event) |> Map.delete(:schema_version)
      assert {:error, errors} = Validator.validate(event)
      assert :schema_version in Keyword.keys(errors)
    end

    test "unsupported schema_version fails" do
      event = build(:event, schema_version: 999)
      assert {:error, errors} = Validator.validate(event)
      assert :schema_version in Keyword.keys(errors)
    end

    test "empty event_type fails" do
      event = build(:event, event_type: "")
      assert {:error, errors} = Validator.validate(event)
      assert :event_type in Keyword.keys(errors)
    end

    test "nil event_type fails" do
      event = build(:event, event_type: nil)
      assert {:error, errors} = Validator.validate(event)
      assert :event_type in Keyword.keys(errors)
    end

    test "missing occurred_at fails" do
      event = build(:event) |> Map.delete(:occurred_at)
      assert {:error, errors} = Validator.validate(event)
      assert :occurred_at in Keyword.keys(errors)
    end

    test "event with occurred_at far in the future is flagged" do
      future = DateTime.add(DateTime.utc_now(), 365 * 86400, :second)
      event = build(:event, occurred_at: future)
      assert {:error, errors} = Validator.validate(event)
      assert :occurred_at in Keyword.keys(errors)
    end

    test "oversized attributes map fails validation" do
      huge = Map.new(1..10_000, fn i -> {"key_#{i}", "value_#{i}"} end)
      event = build(:event, attributes: huge)
      assert {:error, errors} = Validator.validate(event)
      assert :attributes in Keyword.keys(errors)
    end

    test "valid category passes" do
      for cat <- ~w(authentication network intrusion_detection reconnaissance) do
        event = build(:event, category: cat)
        assert :ok = Validator.validate(event)
      end
    end

    test "event_id must be a non-empty string" do
      event = build(:event, event_id: "")
      assert {:error, errors} = Validator.validate(event)
      assert :event_id in Keyword.keys(errors)
    end
  end
end
