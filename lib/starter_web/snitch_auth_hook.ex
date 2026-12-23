defmodule StarterWeb.SnitchAuthHook do
  def on_mount(:check_auth, params, session, socket) do
    case Application.get_env(:starter, :auth_mode, :basic) do
      :accounts ->
        StarterWeb.UserAuth.on_mount(:ensure_authenticated, params, session, socket)

      _ ->
        {:cont, socket}
    end
  end
end
