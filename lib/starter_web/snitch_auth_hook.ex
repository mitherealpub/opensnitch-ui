defmodule OpensnitchWeb.SnitchAuthHook do
  def on_mount(:check_auth, params, session, socket) do
    case Application.get_env(:opensnitch, :auth_mode, :basic) do
      :accounts ->
        OpensnitchWeb.UserAuth.on_mount(:ensure_authenticated, params, session, socket)

      _ ->
        {:cont, socket}
    end
  end
end
