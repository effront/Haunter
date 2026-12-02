defmodule Haunter.Eclipse.EclipseTest do
  use ExUnit.Case, async: true

  alias Haunter.Eclipse

  import Haunter.Factory

  describe "alerts" do
    test "creates alert with audit entry" do
      alert_attrs = build(:alert)
      assert {:ok, alert, audit} = Eclipse.create_alert(alert_attrs)
      assert alert.alert_id != nil
      assert alert.status == "new"
      assert audit.action == "alert.created"
    end

    test "valid state transitions: new -> acknowledged" do
      alert = build(:alert, status: "new")

      assert {:ok, updated, _audit} =
               Eclipse.transition_alert(alert, "acknowledged", "analyst-01")

      assert updated.status == "acknowledged"
    end

    test "valid state transitions: acknowledged -> investigating" do
      alert = build(:alert, status: "acknowledged")

      assert {:ok, updated, _audit} =
               Eclipse.transition_alert(alert, "investigating", "analyst-01")

      assert updated.status == "investigating"
    end

    test "valid state transitions: investigating -> resolved" do
      alert = build(:alert, status: "investigating")
      assert {:ok, updated, _audit} = Eclipse.transition_alert(alert, "resolved", "analyst-01")
      assert updated.status == "resolved"
    end

    test "valid state transitions: new -> dismissed" do
      alert = build(:alert, status: "new")
      assert {:ok, updated, _audit} = Eclipse.transition_alert(alert, "dismissed", "analyst-01")
      assert updated.status == "dismissed"
    end

    test "invalid state transition: dismissed -> new fails" do
      alert = build(:alert, status: "dismissed")
      assert {:error, :invalid_transition} = Eclipse.transition_alert(alert, "new", "analyst-01")
    end

    test "invalid state transition: resolved -> new fails" do
      alert = build(:alert, status: "resolved")
      assert {:error, :invalid_transition} = Eclipse.transition_alert(alert, "new", "analyst-01")
    end

    test "transition audit includes actor and timestamp" do
      alert = build(:alert, status: "new")
      {:ok, _, audit} = Eclipse.transition_alert(alert, "acknowledged", "analyst-01")
      assert audit.actor == "analyst-01"
      assert %DateTime{} = audit.timestamp
      assert audit.from_status == "new"
      assert audit.to_status == "acknowledged"
    end
  end

  describe "incidents" do
    test "creates incident" do
      incident_attrs = build(:incident)
      assert {:ok, incident, audit} = Eclipse.create_incident(incident_attrs)
      assert incident.status == "new"
      assert audit.action == "incident.created"
    end

    test "incident state machine: new -> investigating -> resolved" do
      incident = build(:incident, status: "new")

      assert {:ok, investigating, _} =
               Eclipse.transition_incident(incident, "investigating", "analyst-01")

      assert investigating.status == "investigating"

      assert {:ok, resolved, _} =
               Eclipse.transition_incident(investigating, "resolved", "analyst-01")

      assert resolved.status == "resolved"
    end

    test "assigns incident to analyst with audit" do
      incident = build(:incident, status: "investigating")
      assert {:ok, assigned, audit} = Eclipse.assign_incident(incident, "analyst-02", "lead-01")
      assert assigned.assignee == "analyst-02"
      assert audit.action == "incident.assigned"
      assert audit.actor == "lead-01"
    end

    test "reassignment preserves previous assignee in audit" do
      incident = build(:incident, status: "investigating", assignee: "analyst-01")
      {:ok, _, audit} = Eclipse.assign_incident(incident, "analyst-02", "lead-01")
      assert audit.previous_assignee == "analyst-01"
    end
  end

  describe "suppressions" do
    test "suppressed alert matches scope" do
      suppression =
        build(:suppression,
          scope: %{
            "rule_id" => "haunter.auth.failure-threshold",
            "asset_id" => "asset-test-01"
          }
        )

      alert = build(:alert, rule_id: "haunter.auth.failure-threshold")
      event_asset = "asset-test-01"

      assert Eclipse.suppressed?(alert, event_asset, [suppression])
    end

    test "non-matching suppression does not suppress" do
      suppression =
        build(:suppression,
          scope: %{
            "rule_id" => "haunter.auth.failure-threshold",
            "asset_id" => "asset-other"
          }
        )

      alert = build(:alert, rule_id: "haunter.auth.failure-threshold")
      assert not Eclipse.suppressed?(alert, "asset-test-01", [suppression])
    end

    test "expired suppression does not suppress" do
      suppression =
        build(:suppression,
          scope: %{"rule_id" => "haunter.auth.failure-threshold"},
          expires_at: DateTime.add(DateTime.utc_now(), -3600, :second)
        )

      alert = build(:alert, rule_id: "haunter.auth.failure-threshold")
      assert not Eclipse.suppressed?(alert, "asset-test-01", [suppression])
    end

    test "suppressed matches remain auditable" do
      suppression = build(:suppression)
      alert = build(:alert, rule_id: "haunter.auth.failure-threshold")

      {suppressed, audit} = Eclipse.check_suppression(alert, "asset-test-01", [suppression])
      assert suppressed == true
      assert audit.suppression_id == suppression.suppression_id
      assert audit.reason =~ "benign"
    end
  end

  describe "notifications" do
    test "new alert triggers notification" do
      alert = build(:alert, status: "new", severity: "high")
      notifications = Eclipse.build_notifications(alert)
      assert length(notifications) > 0
      assert hd(notifications).type == :alert_created
    end
  end
end
