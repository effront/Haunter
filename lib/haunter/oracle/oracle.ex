defmodule Haunter.Oracle do
  import Ecto.Query

  alias Haunter.Repo
  alias Haunter.Oracle.{Asset, AssetObservation, Finding, CoverageRun}

  def upsert_asset(attrs) do
    case find_existing_asset(attrs) do
      nil ->
        now = DateTime.utc_now()

        attrs =
          attrs
          |> Map.put_new(:first_seen, now)
          |> Map.put(:last_seen, now)

        %Asset{}
        |> Asset.changeset(attrs)
        |> Repo.insert()

      existing ->
        existing
        |> Asset.changeset(Map.put(attrs, :last_seen, DateTime.utc_now()))
        |> Repo.update()
    end
  end

  defp find_existing_asset(%{external_id: ext_id, tenant_id: tenant_id})
       when is_binary(ext_id) do
    Repo.get_by(Asset, external_id: ext_id, tenant_id: tenant_id)
  end

  defp find_existing_asset(_), do: nil

  def get_asset(id), do: Repo.get(Asset, id)

  def insert_observation(attrs) do
    %AssetObservation{}
    |> AssetObservation.changeset(attrs)
    |> Repo.insert()
  end

  def insert_finding(attrs) do
    %Finding{}
    |> Finding.changeset(Map.put_new(attrs, :imported_at, DateTime.utc_now()))
    |> Repo.insert(
      on_conflict: :nothing,
      conflict_target: [:external_id, :tenant_id]
    )
  end

  def get_finding(id), do: Repo.get(Finding, id)

  def get_asset_risk(asset_id, _tenant_id) do
    get_asset_risk(asset_id)
  end

  def get_asset_risk(asset_id) do
    weights = Application.get_env(:haunter, :oracle)[:priority_weights] || default_weights()

    asset = Repo.get(Asset, asset_id)

    if asset do
      severity_score = compute_severity_score(asset_id)
      confidence_score = compute_confidence_score(asset_id)
      criticality = asset.criticality || 0.5
      exposure_score = compute_exposure_score(asset_id)

      priority =
        100 *
          (weights.severity * severity_score +
             weights.confidence * confidence_score +
             weights.asset_criticality * criticality +
             weights.exposure * exposure_score)

      level =
        cond do
          priority >= 75 -> "urgent"
          priority >= 50 -> "high"
          priority >= 25 -> "medium"
          true -> "low"
        end

      {:ok,
       %{
         asset_id: asset_id,
         priority: priority,
         level: level,
         factors: %{
           severity: severity_score,
           confidence: confidence_score,
           asset_criticality: criticality,
           exposure: exposure_score
         }
       }}
    else
      {:error, :not_found}
    end
  end

  defp compute_severity_score(asset_id) do
    findings =
      Finding
      |> where([f], f.asset_id == ^asset_id and f.status == "open")
      |> Repo.all()

    if Enum.empty?(findings) do
      0.0
    else
      findings
      |> Enum.map(&severity_to_number/1)
      |> Enum.max()
    end
  end

  defp severity_to_number(%{severity: "CRITICAL"}), do: 1.0
  defp severity_to_number(%{severity: "HIGH"}), do: 0.8
  defp severity_to_number(%{severity: "MEDIUM"}), do: 0.5
  defp severity_to_number(%{severity: "LOW"}), do: 0.2
  defp severity_to_number(%{severity: "INFO"}), do: 0.0
  defp severity_to_number(_), do: 0.0

  defp compute_confidence_score(asset_id) do
    Finding
    |> where([f], f.asset_id == ^asset_id and f.status == "open")
    |> where([f], f.validation_status == "CONFIRMED")
    |> Repo.aggregate(:count)
    |> then(fn
      0 -> 0.0
      n when n >= 3 -> 1.0
      n -> n / 3.0
    end)
  end

  defp compute_exposure_score(asset_id) do
    Finding
    |> where([f], f.asset_id == ^asset_id and f.status == "open")
    |> where([f], not is_nil(f.cvss_score))
    |> Repo.all()
    |> case do
      [] ->
        0.0

      findings ->
        findings
        |> Enum.map(& &1.cvss_score)
        |> Enum.max()
        |> Kernel./(10.0)
    end
  end

  defp default_weights do
    %{severity: 0.45, confidence: 0.25, asset_criticality: 0.20, exposure: 0.10}
  end

  def query_assets(filters \\ %{}) do
    Asset
    |> filter_by(:tenant_id, filters[:tenant_id])
    |> filter_by(:owner, filters[:owner])
    |> maybe_search_identifiers(filters[:search])
    |> apply_pagination(filters)
    |> Repo.all()
  end

  def query_findings(filters \\ %{}) do
    Finding
    |> filter_by(:tenant_id, filters[:tenant_id])
    |> filter_by(:asset_id, filters[:asset_id])
    |> filter_by(:severity, filters[:severity])
    |> filter_by(:status, filters[:status])
    |> filter_by(:source, filters[:source])
    |> apply_pagination(filters)
    |> Repo.all()
  end

  def insert_coverage_run(attrs) do
    %CoverageRun{}
    |> CoverageRun.changeset(attrs)
    |> Repo.insert()
  end

  def get_coverage_run(id), do: Repo.get(CoverageRun, id)

  def detection_coverage(tenant_id) do
    total_rules = Haunter.Phantom.RuleStore.count()

    active_alerts =
      Haunter.Eclipse.Alert
      |> where([a], a.tenant_id == ^tenant_id and a.status != "dismissed")
      |> Repo.aggregate(:count)

    {:ok,
     %{
       total_rules: total_rules,
       active_alerts: active_alerts,
       tenant_id: tenant_id
     }}
  rescue
    e -> {:error, Exception.message(e)}
  end

  def search_findings(query_text, tenant_id, pagination) do
    pattern = "%#{query_text}%"

    query =
      Finding
      |> where([f], f.tenant_id == ^tenant_id)
      |> where([f], ilike(f.title, ^pattern) or ilike(f.module, ^pattern))
      |> order_by([f], desc: f.imported_at)
      |> limit(^(pagination.page_size + 1))

    query =
      if pagination.cursor do
        where(query, [f], f.id < ^pagination.cursor)
      else
        query
      end

    items = Repo.all(query)
    meta = HaunterApi.Plugs.Pagination.build_meta(items, pagination.page_size)
    {:ok, Enum.take(items, pagination.page_size), meta}
  rescue
    e -> {:error, Exception.message(e)}
  end

  def purple_team_report(assessment_id, tenant_id) do
    case Repo.get_by(CoverageRun, id: assessment_id, tenant_id: tenant_id) do
      nil -> {:error, :not_found}
      run -> {:ok, run}
    end
  end

  defp filter_by(query, _field, nil), do: query
  defp filter_by(query, field, value), do: where(query, [r], field(r, ^field) == ^value)

  defp maybe_search_identifiers(query, nil), do: query

  defp maybe_search_identifiers(query, search) do
    pattern = "%#{search}%"
    where(query, [a], fragment("?::text ILIKE ?", a.identifiers, ^pattern))
  end

  defp apply_pagination(query, filters) do
    limit = min(filters[:limit] || 100, 1000)
    offset = filters[:offset] || 0

    query
    |> limit(^limit)
    |> offset(^offset)
  end
end
