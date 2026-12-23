defmodule Opensnitch.Repo.Migrations.CreateSnitchRules do
  use Ecto.Migration

  def change do
    create table(:snitch_rules) do
      add :name, :string, null: false
      add :enabled, :boolean, default: true, null: false
      add :precedence, :boolean, default: false, null: false
      add :action, :string, null: false
      add :duration, :string, null: false
      add :operator_type, :string, default: "simple", null: false
      add :operand, :string, null: false
      add :data, :string, null: false
      add :sensitive, :boolean, default: false, null: false

      timestamps(type: :utc_datetime)
    end

    create unique_index(:snitch_rules, [:name])
  end
end
