defmodule Haunter.Integrations do
  @moduledoc false
  alias Haunter.Repo
  alias Haunter.Graveyard.InboxItem

  def register_import(attrs) do
    inbox_attrs = %{
      payload: normalize_data(attrs.data),
      source_id: attrs.source,
      tenant_id: attrs.tenant_id,
      status: "pending",
      max_attempts: 3
    }

    %InboxItem{}
    |> InboxItem.changeset(inbox_attrs)
    |> Repo.insert()
  end

  defp normalize_data({:file, path}), do: %{"_file_path" => path}
  defp normalize_data(data) when is_list(data), do: %{"records" => data}
  defp normalize_data(data) when is_map(data), do: data
end
