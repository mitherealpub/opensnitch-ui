defmodule OpensnitchWeb.PageController do
  use OpensnitchWeb, :controller

  alias Opensnitch.Accounts.Scope

  def home(conn, params) do
    auth_mode = Application.get_env(:opensnitch, :auth_mode, :basic)
    status = resolve_auth_status(conn, auth_mode)

    if status != :logged_out and params["stay"] != "1" do
      redirect(conn, to: ~p"/snitch")
    else
      render(conn, :home,
        page_title: "OpenSnitch Firewall UI",
        auth_status: status,
        user_email: current_user_email(conn),
        login_path: login_path(auth_mode)
      )
    end
  end

  defp resolve_auth_status(_conn, :none), do: :open

  defp resolve_auth_status(conn, :accounts) do
    if match?(%{current_scope: %Scope{user: %{id: _}}}, conn.assigns) do
      :account
    else
      :logged_out
    end
  end

  defp resolve_auth_status(conn, :basic) do
    if Plug.Conn.get_req_header(conn, "authorization") != [] do
      :basic
    else
      :logged_out
    end
  end

  defp current_user_email(%{assigns: %{current_scope: %Scope{user: %{email: email}}}}), do: email
  defp current_user_email(_conn), do: nil

  defp login_path(:accounts), do: ~p"/users/log-in"
  defp login_path(_other), do: ~p"/snitch"
end
