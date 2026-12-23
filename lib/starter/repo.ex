defmodule Starter.Repo do
  use Ecto.Repo,
    otp_app: :starter,
    adapter: Application.compile_env(:starter, :db_adapter, Ecto.Adapters.SQLite3)
end
