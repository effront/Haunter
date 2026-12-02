defmodule Haunter.Phantom.Compiler do
  alias Haunter.Phantom.Rule

  @required_keys ~w(id version name severity match)
  @max_regex_length 1024

  def compile_file(path) do
    case YamlElixir.read_from_file(path) do
      {:ok, yaml} -> compile(yaml)
      {:error, reason} -> {:error, {:yaml_parse_error, reason}}
    end
  end

  def compile_string(str) do
    case YamlElixir.read_from_string(str) do
      {:ok, yaml} -> compile(yaml)
      {:error, reason} -> {:error, {:yaml_parse_error, reason}}
    end
  end

  def compile(definition) when is_map(definition) do
    with :ok <- validate_required(definition),
         :ok <- validate_severity(definition),
         {:ok, match} <- compile_match(definition["match"]),
         {:ok, aggregate} <- compile_aggregate(definition["aggregate"]) do
      hash = compute_hash(definition)

      {combinator, predicates} = extract_combinator_predicates(match)
      matcher = build_matcher(match)

      rule = %Rule{
        id: definition["id"],
        version: definition["version"],
        name: definition["name"],
        status: definition["status"] || "active",
        severity: definition["severity"],
        match: match,
        aggregate: aggregate,
        metadata: definition["metadata"],
        hash: hash,
        predicates: predicates,
        combinator: combinator,
        matcher: matcher
      }

      {:ok, rule}
    end
  end

  def compile(_), do: {:error, :invalid_definition}

  defp validate_required(definition) do
    missing = Enum.filter(@required_keys, &(not Map.has_key?(definition, &1)))

    case missing do
      [] -> :ok
      [field | _] -> {:error, %{field: String.to_atom(field)}}
    end
  end

  defp validate_severity(%{"severity" => s}) do
    if Rule.valid_severity?(s), do: :ok, else: {:error, {:invalid_severity, s}}
  end

  def compile_match(%{"all" => predicates}) when is_list(predicates) do
    with {:ok, compiled} <- compile_predicates(predicates) do
      {:ok, {:all, compiled}}
    end
  end

  def compile_match(%{"any" => predicates}) when is_list(predicates) do
    with {:ok, compiled} <- compile_predicates(predicates) do
      {:ok, {:any, compiled}}
    end
  end

  def compile_match(%{"not" => predicate}) when is_map(predicate) do
    with {:ok, compiled} <- compile_match(predicate) do
      {:ok, {:not, compiled}}
    end
  end

  def compile_match(%{"field" => _, "op" => _} = predicate) do
    compile_predicate(predicate)
  end

  def compile_match(nil), do: {:error, %{field: :match}}
  def compile_match(_), do: {:error, %{field: :match}}

  defp compile_predicates(predicates) do
    results = Enum.map(predicates, &compile_match/1)
    errors = for {:error, e} <- results, do: e

    case errors do
      [] -> {:ok, for({:ok, p} <- results, do: p)}
      [first | _] -> {:error, first}
    end
  end

  defp compile_predicate(%{"field" => field, "op" => op} = pred) do
    value = Map.get(pred, "value")
    path = String.split(field, ".")

    case compile_op(op, value) do
      {:ok, op_fn} -> {:ok, {:predicate, path, op_fn, %{field: field, op: op, value: value}}}
      {:error, _} = err -> err
    end
  end

  defp compile_op("eq", value), do: {:ok, {:eq, value}}
  defp compile_op("neq", value), do: {:ok, {:neq, value}}
  defp compile_op("gt", value) when is_number(value), do: {:ok, {:gt, value}}
  defp compile_op("gte", value) when is_number(value), do: {:ok, {:gte, value}}
  defp compile_op("lt", value) when is_number(value), do: {:ok, {:lt, value}}
  defp compile_op("lte", value) when is_number(value), do: {:ok, {:lte, value}}
  defp compile_op("in", value) when is_list(value), do: {:ok, {:in, value}}
  defp compile_op("not_in", value) when is_list(value), do: {:ok, {:not_in, value}}
  defp compile_op("exists", _), do: {:ok, :exists}
  defp compile_op("not_exists", _), do: {:ok, :not_exists}
  defp compile_op("contains", value) when is_binary(value), do: {:ok, {:contains, value}}
  defp compile_op("starts_with", value) when is_binary(value), do: {:ok, {:starts_with, value}}
  defp compile_op("ends_with", value) when is_binary(value), do: {:ok, {:ends_with, value}}

  defp compile_op("regex", value) when is_binary(value) do
    if String.length(value) > @max_regex_length do
      {:error, %{reason: :regex_too_long, length: String.length(value)}}
    else
      case Regex.compile(value) do
        {:ok, regex} -> {:ok, {:regex, regex}}
        {:error, reason} -> {:error, %{reason: :invalid_regex, detail: reason}}
      end
    end
  end

  defp compile_op(op, _), do: {:error, %{reason: :unknown_operator, op: op}}

  defp compile_aggregate(nil), do: {:ok, nil}

  defp compile_aggregate(%{} = agg) do
    {:ok,
     %{
       group_by: Map.get(agg, "group_by", []),
       window_seconds: Map.get(agg, "window_seconds", 300),
       count_gte: Map.get(agg, "count_gte"),
       count_lte: Map.get(agg, "count_lte"),
       sequence: Map.get(agg, "sequence")
     }}
  end

  defp compute_hash(definition) do
    definition
    |> Jason.encode!()
    |> then(&:crypto.hash(:sha256, &1))
    |> Base.encode16(case: :lower)
  end

  defp extract_combinator_predicates({:all, preds}) do
    flat = flatten_predicates(preds)
    {:all, flat}
  end

  defp extract_combinator_predicates({:any, preds}) do
    flat = flatten_predicates(preds)
    {:any, flat}
  end

  defp extract_combinator_predicates({:not, _} = pred) do
    {:not, [pred]}
  end

  defp extract_combinator_predicates({:predicate, _, _, _} = pred) do
    {:all, [pred_to_map(pred)]}
  end

  defp flatten_predicates(preds) do
    Enum.map(preds, fn
      {:predicate, path, _op, meta} -> %{field_path: path, meta: meta}
      other -> other
    end)
  end

  defp pred_to_map({:predicate, path, _op, meta}), do: %{field_path: path, meta: meta}

  defp build_matcher({:all, preds}) do
    fn event ->
      Enum.all?(preds, &eval_predicate(&1, event))
    end
  end

  defp build_matcher({:any, preds}) do
    fn event ->
      Enum.any?(preds, &eval_predicate(&1, event))
    end
  end

  defp build_matcher({:not, inner}) do
    inner_fn = build_matcher(inner)
    fn event -> not inner_fn.(event) end
  end

  defp build_matcher({:predicate, _, _, _} = pred) do
    fn event -> eval_predicate(pred, event) end
  end

  defp eval_predicate({:predicate, path, op, _meta}, event) do
    value = get_in_path(event, path)
    eval_op(op, value)
  end

  defp eval_predicate(_, _event), do: true

  defp eval_op({:eq, expected}, actual), do: actual == expected
  defp eval_op({:neq, expected}, actual), do: actual != expected
  defp eval_op({:gt, expected}, actual) when is_number(actual), do: actual > expected
  defp eval_op({:gte, expected}, actual) when is_number(actual), do: actual >= expected
  defp eval_op({:lt, expected}, actual) when is_number(actual), do: actual < expected
  defp eval_op({:lte, expected}, actual) when is_number(actual), do: actual <= expected
  defp eval_op({:in, list}, actual), do: actual in list
  defp eval_op({:not_in, list}, actual), do: actual not in list
  defp eval_op(:exists, actual), do: actual != nil
  defp eval_op(:not_exists, actual), do: actual == nil

  defp eval_op({:contains, substr}, actual) when is_binary(actual),
    do: String.contains?(actual, substr)

  defp eval_op({:starts_with, prefix}, actual) when is_binary(actual),
    do: String.starts_with?(actual, prefix)

  defp eval_op({:ends_with, suffix}, actual) when is_binary(actual),
    do: String.ends_with?(actual, suffix)

  defp eval_op({:regex, re}, actual) when is_binary(actual), do: Regex.match?(re, actual)
  defp eval_op(_, _), do: false

  defp get_in_path(map, []) when is_map(map), do: map

  defp get_in_path(map, [key | rest]) when is_map(map) do
    val = Map.get(map, key) || Map.get(map, String.to_existing_atom(key))
    get_in_path(val, rest)
  rescue
    ArgumentError -> nil
  end

  defp get_in_path(_, _), do: nil
end
