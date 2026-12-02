defmodule Haunter.Phantom.Rule do
  @enforce_keys [:id, :version, :name, :severity, :match]
  defstruct [
    :id,
    :version,
    :name,
    :status,
    :severity,
    :match,
    :aggregate,
    :metadata,
    :hash,
    predicates: [],
    combinator: :all,
    matcher: nil
  ]

  @valid_severities ~w(critical high medium low info)
  @valid_statuses ~w(active experimental disabled)

  def valid_severity?(s), do: s in @valid_severities
  def valid_status?(s), do: s in @valid_statuses

  def predicates(%__MODULE__{match: {:all, preds}}), do: preds
  def predicates(%__MODULE__{match: {:any, preds}}), do: preds
  def predicates(%__MODULE__{match: {:not, pred}}), do: [pred]
  def predicates(%__MODULE__{match: {:predicate, _, _, _} = p}), do: [p]
  def predicates(_), do: []

  def combinator(%__MODULE__{match: {c, _}}) when c in [:all, :any, :not], do: c
  def combinator(_), do: :all
end
