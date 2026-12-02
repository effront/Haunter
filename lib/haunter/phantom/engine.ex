defmodule Haunter.Phantom.Engine do
  @regex_timeout_ms 100

  def evaluate(event, rule) when is_map(event) and is_map(rule) do
    matched = evaluate_predicates(event, rule.combinator, rule.predicates)

    if matched do
      result = %{
        rule_id: rule.id,
        rule_version: rule[:version],
        rule_hash: rule[:hash],
        severity: rule[:severity],
        matched_predicates: rule.predicates
      }

      {:match, result}
    else
      :no_match
    end
  end

  def evaluate(event, rules) when is_map(event) and is_list(rules) do
    for rule <- rules,
        status = Map.get(rule, :status, "active"),
        status in ["active", nil],
        {:match, evidence} <- [evaluate(event, rule)] do
      {rule, evidence}
    end
  end

  def evaluate(_, _), do: []

  def evaluate_all(event, rules) when is_list(rules) do
    Enum.flat_map(rules, fn rule ->
      case evaluate(event, rule) do
        {:match, result} -> [result]
        :no_match -> []
      end
    end)
  end

  defp evaluate_predicates(event, :all, predicates) do
    Enum.all?(predicates, &predicate_matches?(event, &1))
  end

  defp evaluate_predicates(event, :any, predicates) do
    Enum.any?(predicates, &predicate_matches?(event, &1))
  end

  defp evaluate_predicates(event, :not, predicates) do
    not Enum.any?(predicates, &predicate_matches?(event, &1))
  end

  defp predicate_matches?(event, %{field_path: path, op: op, value: value}) do
    actual = resolve_path(event, path)
    evaluate_op(op, value, actual)
  end

  defp predicate_matches?(_event, _), do: false

  defp evaluate_op(:eq, expected, actual), do: actual == expected
  defp evaluate_op(:neq, expected, actual), do: actual != expected
  defp evaluate_op(:gt, expected, actual) when is_number(actual), do: actual > expected
  defp evaluate_op(:gte, expected, actual) when is_number(actual), do: actual >= expected
  defp evaluate_op(:lt, expected, actual) when is_number(actual), do: actual < expected
  defp evaluate_op(:lte, expected, actual) when is_number(actual), do: actual <= expected
  defp evaluate_op(:in, expected, actual) when is_list(expected), do: actual in expected
  defp evaluate_op(:not_in, expected, actual) when is_list(expected), do: actual not in expected
  defp evaluate_op(:exists, _, actual), do: actual != nil
  defp evaluate_op(:not_exists, _, actual), do: actual == nil

  defp evaluate_op(:contains, substr, actual) when is_binary(actual) do
    String.contains?(actual, substr)
  end

  defp evaluate_op(:contains, value, actual) when is_list(actual) do
    value in actual
  end

  defp evaluate_op(:starts_with, prefix, actual) when is_binary(actual) do
    String.starts_with?(actual, prefix)
  end

  defp evaluate_op(:ends_with, suffix, actual) when is_binary(actual) do
    String.ends_with?(actual, suffix)
  end

  defp evaluate_op(:regex, pattern, actual) when is_binary(actual) and is_binary(pattern) do
    case Regex.compile(pattern) do
      {:ok, regex} ->
        task = Task.async(fn -> Regex.match?(regex, actual) end)

        case Task.yield(task, @regex_timeout_ms) || Task.shutdown(task) do
          {:ok, result} -> result
          _ -> false
        end

      {:error, _} ->
        false
    end
  end

  defp evaluate_op(:regex, %Regex{} = regex, actual) when is_binary(actual) do
    task = Task.async(fn -> Regex.match?(regex, actual) end)

    case Task.yield(task, @regex_timeout_ms) || Task.shutdown(task) do
      {:ok, result} -> result
      _ -> false
    end
  end

  defp evaluate_op(_, _, _), do: false

  def resolve_path(map, [key]) when is_map(map) do
    resolve_key(map, key)
  end

  def resolve_path(map, [key | rest]) when is_map(map) do
    case resolve_key(map, key) do
      nil -> nil
      nested when is_map(nested) -> resolve_path(nested, rest)
      _ -> nil
    end
  end

  def resolve_path(_, _), do: nil

  defp resolve_key(map, key) when is_atom(key) do
    Map.get(map, key) || Map.get(map, Atom.to_string(key))
  end

  defp resolve_key(map, key) when is_binary(key) do
    Map.get(map, key) || Map.get(map, String.to_existing_atom(key))
  rescue
    ArgumentError -> nil
  end
end
