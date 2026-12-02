defmodule Haunter.Eclipse.Suppression do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__]}
  @primary_key {:id, :binary_id, autogenerate: true}

  schema "suppressions" do
    field(:scope, :map)
    field(:reason, :string)
    field(:author, :string)
    field(:expires_at, :utc_datetime_usec)
    field(:active, :boolean, default: true)
    field(:tenant_id, :string)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(scope reason author tenant_id)a
  @optional ~w(expires_at active)a

  def changeset(suppression, attrs) do
    suppression
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
  end
end
