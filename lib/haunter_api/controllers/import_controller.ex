defmodule HaunterApi.Controllers.ImportController do
  @moduledoc false
  alias HaunterApi.JSON

  @valid_sources ["ohmz", "anarcry"]

  def create(conn) do
    tenant_id = conn.assigns.tenant_id

    with {:ok, source} <- validate_source(conn.body_params),
         {:ok, data} <- validate_data(conn.body_params) do
      attrs = %{
        tenant_id: tenant_id,
        source: source,
        data: data,
        format: conn.body_params["format"] || "json"
      }

      case Haunter.Integrations.register_import(attrs) do
        {:ok, job} ->
          JSON.success(conn, %{job_id: job.id, status: "registered"}, 202)

        {:error, reason} ->
          JSON.error(conn, to_string(reason), 422)
      end
    else
      {:error, reason} -> JSON.error(conn, reason, 400)
    end
  end

  defp validate_source(%{"source" => source}) when source in @valid_sources, do: {:ok, source}

  defp validate_source(%{"source" => s}),
    do: {:error, "unknown source '#{s}', expected one of: #{Enum.join(@valid_sources, ", ")}"}

  defp validate_source(_), do: {:error, "required: 'source' (ohmz or anarcry)"}

  defp validate_data(%{"data" => data}) when is_list(data) or is_map(data), do: {:ok, data}
  defp validate_data(%{"file_path" => path}) when is_binary(path), do: {:ok, {:file, path}}
  defp validate_data(_), do: {:error, "required: 'data' (array/object) or 'file_path' (string)"}
end
