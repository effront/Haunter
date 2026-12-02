defmodule Haunter.Oracle.Asset do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__, :observations, :findings]}
  @primary_key {:id, :binary_id, autogenerate: true}
  @foreign_key_type :binary_id

  schema "assets" do
    field(:external_id, :string)
    field(:identifiers, :map)
    field(:owner, :string)
    field(:criticality, :float)
    field(:first_seen, :utc_datetime_usec)
    field(:last_seen, :utc_datetime_usec)
    field(:metadata, :map)
    field(:tenant_id, :string)

    has_many(:observations, Haunter.Oracle.AssetObservation)
    has_many(:findings, Haunter.Oracle.Finding)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(tenant_id)a
  @optional ~w(external_id identifiers owner criticality first_seen last_seen metadata)a

  def changeset(asset, attrs) do
    asset
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_number(:criticality, greater_than_or_equal_to: 0.0, less_than_or_equal_to: 1.0)
  end
end
