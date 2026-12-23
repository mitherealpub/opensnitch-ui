defmodule OpensnitchWeb.SnitchAuthHook do
  @moduledoc """
  LiveView `on_mount` hook that enforces the configured `AUTH_MODE`
  when a WebSocket connection mounts `/snitch`.
  """

  def on_mount(:check_auth, params, session, socket) do
    case Application.get_env(:opensnitch, :auth_mode, :basic) do
      :accounts ->
        OpensnitchWeb.UserAuth.on_mount(:require_authenticated, params, session, socket)

      _other ->
        {:cont, socket}
    end
  end
end
