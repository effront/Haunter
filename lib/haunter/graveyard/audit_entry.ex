defmodule Haunter.Graveyard.AuditEntry do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__]}
  @primary_key {:id, :binary_id, autogenerate: true}

  schema "audit_entries" do
    field(:actor, :string)
    field(:action, :string)
    field(:entity_type, :string)
    field(:entity_id, :string)
    field(:change_summary, :map)
    field(:tenant_id, :string)
    field(:inserted_at, :utc_datetime_usec)
  end

  @required ~w(actor action entity_type entity_id tenant_id)a
  @optional ~w(change_summary inserted_at)a

  def changeset(entry, attrs) do
    entry
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> put_timestamp()
  end

  defp put_timestamp(changeset) do
    if get_field(changeset, :inserted_at) do
      changeset
    else
      put_change(changeset, :inserted_at, DateTime.utc_now())
    end
  end
end
