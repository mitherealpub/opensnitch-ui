defmodule OpensnitchWeb.PageController do
  use OpensnitchWeb, :controller

  def home(conn, _params) do
    auth_mode = System.get_env("AUTH_MODE", "basic")
    db_adapter = System.get_env("DB_ADAPTER", "sqlite")

    render(conn, :home,
      page_title: "OpenSnitch Phoenix Firewall UI",
      auth_mode: auth_mode,
      db_adapter: db_adapter
    )
  end
end
