defmodule Haunter.Eclipse.Alert do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__, :rule_version, :incident, :suppression]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id

  schema "alerts" do
    belongs_to(:rule_version, Haunter.Graveyard.RuleVersion)
    field(:event_ids, {:array, :string}, default: [])
    field(:severity, :string)
    field(:confidence, :float)
    field(:title, :string)
    field(:description, :string)
    field(:matched_predicates, :map)
    field(:status, :string, default: "new")
    belongs_to(:incident, Haunter.Eclipse.Incident)
    belongs_to(:suppression, Haunter.Eclipse.Suppression)
    field(:tenant_id, :string)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(severity title tenant_id)a
  @optional ~w(rule_version_id event_ids confidence description matched_predicates status
               incident_id suppression_id)a
  @valid_severities ~w(critical high medium low info)
  @valid_statuses ~w(new acknowledged investigating resolved dismissed)

  def changeset(alert, attrs) do
    alert
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_inclusion(:severity, @valid_severities)
    |> validate_inclusion(:status, @valid_statuses)
    |> validate_number(:confidence, greater_than_or_equal_to: 0.0, less_than_or_equal_to: 1.0)
    |> foreign_key_constraint(:rule_version_id)
    |> foreign_key_constraint(:incident_id)
    |> foreign_key_constraint(:suppression_id)
  end
end
