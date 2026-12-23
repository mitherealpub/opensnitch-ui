defmodule StarterWeb.PageController do
  use StarterWeb, :controller

  def home(conn, _params) do
    auth_mode = System.get_env("AUTH_MODE", "basic")

    if already_authenticated?(conn, auth_mode) do
      redirect(conn, to: ~p"/snitch")
    else
      render(conn, :home,
        page_title: "OpenSnitch Firewall UI",
        uses_accounts?: auth_mode == "accounts"
      )
    end
  end

  defp already_authenticated?(_conn, "none"), do: true

  defp already_authenticated?(conn, "accounts") do
    not is_nil(conn.assigns[:current_user])
  end

  defp already_authenticated?(conn, _basic) do
    # Redirect if the browser already sent valid Basic Auth credentials
    # (or if your Basic Auth plug sets a session/assign flag)
    Plug.Conn.get_req_header(conn, "authorization") != []
  end
end
