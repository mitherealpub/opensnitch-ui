defmodule Opensnitch.Repo do
  use Ecto.Repo,
    otp_app: :opensnitch,
    adapter: Application.compile_env(:opensnitch, :db_adapter, Ecto.Adapters.SQLite3)
end
