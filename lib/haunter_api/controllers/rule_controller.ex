defmodule HaunterApi.Controllers.RuleController do
  @moduledoc false
  alias HaunterApi.JSON

  def validate(conn) do
    case conn.body_params do
      %{"rule" => rule_def} when is_map(rule_def) ->
        case Haunter.Phantom.validate_rule(rule_def) do
          {:ok, validated} ->
            JSON.success(conn, %{valid: true, rule: validated})

          {:error, errors} when is_list(errors) ->
            JSON.success(conn, %{valid: false, errors: errors}, 200)

          {:error, reason} ->
            JSON.error(conn, to_string(reason), 422)
        end

      _ ->
        JSON.error(conn, "request body must contain a 'rule' object", 400)
    end
  end
end
