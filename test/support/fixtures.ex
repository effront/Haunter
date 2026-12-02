defmodule Haunter.Fixtures do
  @moduledoc false

  @fixtures_dir Path.join([File.cwd!(), "test", "fixtures"])

  def ohmz_scan_json, do: load_json("ohmz_scan.json")
  def ohmz_scan_ndjson, do: load_lines("ohmz_scan.ndjson")
  def anarcry_findings_json, do: load_json("anarcry_findings.json")
  def anarcry_sarif_json, do: load_json("anarcry_sarif.json")
  def purple_team_manifest, do: load_json("purple_team_manifest.json")
  def events_ndjson, do: load_lines("events.ndjson")
  def detection_rules_yaml, do: load_raw("detection_rules.yaml")

  def fixture_path(name), do: Path.join(@fixtures_dir, name)

  defp load_json(name) do
    Path.join(@fixtures_dir, name)
    |> File.read!()
    |> Jason.decode!()
  end

  defp load_lines(name) do
    Path.join(@fixtures_dir, name)
    |> File.read!()
    |> String.split("\n", trim: true)
    |> Enum.map(&Jason.decode!/1)
  end

  defp load_raw(name) do
    Path.join(@fixtures_dir, name)
    |> File.read!()
  end
end
