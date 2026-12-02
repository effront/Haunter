defmodule Haunter.Graveyard.RuleVersion do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__]}
  @primary_key {:id, :binary_id, autogenerate: true}

  schema "rule_versions" do
    field(:rule_id, :string)
    field(:version, :integer)
    field(:hash, :string)
    field(:definition, :map)
    field(:status, :string, default: "draft")
    field(:activated_at, :utc_datetime_usec)
    field(:deactivated_at, :utc_datetime_usec)
    field(:metadata, :map)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(rule_id version hash definition)a
  @optional ~w(status activated_at deactivated_at metadata)a
  @valid_statuses ~w(draft active deprecated)

  def changeset(rule_version, attrs) do
    rule_version
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_inclusion(:status, @valid_statuses)
    |> validate_number(:version, greater_than: 0)
    |> unique_constraint([:rule_id, :version])
  end
end
