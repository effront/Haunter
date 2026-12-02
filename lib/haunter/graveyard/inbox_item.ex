defmodule Haunter.Graveyard.InboxItem do
  use Ecto.Schema
  import Ecto.Changeset

  @derive {Jason.Encoder, except: [:__meta__]}
  @primary_key {:id, :binary_id, autogenerate: true}

  schema "inbox_items" do
    field(:payload, :map)
    field(:source_id, :string)
    field(:status, :string, default: "pending")
    field(:attempts, :integer, default: 0)
    field(:max_attempts, :integer, default: 3)
    field(:lease_owner, :string)
    field(:lease_expires_at, :utc_datetime_usec)
    field(:error_reason, :string)
    field(:tenant_id, :string)

    timestamps(type: :utc_datetime_usec)
  end

  @required ~w(payload source_id tenant_id)a
  @optional ~w(status attempts max_attempts lease_owner lease_expires_at error_reason)a
  @valid_statuses ~w(pending processing completed failed quarantine)

  def changeset(item, attrs) do
    item
    |> cast(attrs, @required ++ @optional)
    |> validate_required(@required)
    |> validate_inclusion(:status, @valid_statuses)
    |> validate_number(:attempts, greater_than_or_equal_to: 0)
    |> validate_number(:max_attempts, greater_than: 0)
  end
end
