defmodule Haunter.Revenant do
  @moduledoc false
  alias Haunter.Repo
  alias Haunter.Revenant.ReplayRun

  def create_replay(attrs) do
    %ReplayRun{}
    |> ReplayRun.changeset(Map.put_new(attrs, :status, "pending"))
    |> Repo.insert()
  end

  def get_replay(id, tenant_id) do
    case Repo.get_by(ReplayRun, id: id, tenant_id: tenant_id) do
      nil -> {:error, :not_found}
      replay -> {:ok, replay}
    end
  end
end
