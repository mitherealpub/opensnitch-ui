defmodule Opensnitch.Snitch.Rule do
  use Ecto.Schema
  import Ecto.Changeset

  schema "snitch_rules" do
    field :name, :string
    field :enabled, :boolean, default: true
    field :precedence, :boolean, default: false
    field :action, :string
    field :duration, :string
    field :operator_type, :string, default: "simple"
    field :operand, :string
    field :data, :string
    field :sensitive, :boolean, default: false

    timestamps(type: :utc_datetime)
  end

  def changeset(rule, attrs) do
    rule
    |> cast(attrs, [
      :name,
      :enabled,
      :precedence,
      :action,
      :duration,
      :operator_type,
      :operand,
      :data,
      :sensitive
    ])
    |> validate_required([:name, :action, :duration, :operand, :data])
    |> validate_inclusion(:action, ["allow", "deny", "reject"])
    |> validate_inclusion(:duration, ["once", "until restart", "always"])
    |> unique_constraint(:name)
  end

  def to_proto(%__MODULE__{} = r) do
    %Protocol.Rule{
      name: r.name,
      enabled: r.enabled,
      precedence: r.precedence,
      action: r.action,
      duration: r.duration,
      operator: %Protocol.Operator{
        type: r.operator_type,
        operand: r.operand,
        data: r.data,
        sensitive: r.sensitive
      }
    }
  end
end
