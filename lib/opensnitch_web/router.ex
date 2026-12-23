defmodule OpensnitchWeb.Router do
  use OpensnitchWeb, :router

  import OpensnitchWeb.UserAuth

  pipeline :browser do
    plug :accepts, ["html"]
    plug :fetch_session
    plug :fetch_live_flash
    plug :put_root_layout, html: {OpensnitchWeb.Layouts, :root}
    plug :protect_from_forgery
    plug :put_secure_browser_headers
    plug :fetch_current_scope_for_user
  end

  pipeline :api do
    plug :accepts, ["json"]
  end

  pipeline :snitch_auth do
    plug :enforce_snitch_auth
  end

  # Public landing & status page (auto-redirects to /snitch when signed in)
  scope "/", OpensnitchWeb do
    pipe_through [:browser]

    get "/", PageController, :home
  end

  # Protected OpenSnitch Firewall UI
  scope "/", OpensnitchWeb do
    pipe_through [:browser, :snitch_auth]

    live_session :snitch_protected,
      on_mount: [{OpensnitchWeb.SnitchAuthHook, :check_auth}] do
      live "/snitch", ConnectionsLive, :index
    end
  end

  ## Authentication routes

  scope "/", OpensnitchWeb do
    pipe_through [:browser, :redirect_if_user_is_authenticated, :require_registration_enabled]

    live_session :registration,
      on_mount: [{OpensnitchWeb.UserAuth, :redirect_if_authenticated}] do
      live "/users/register", UserLive.Registration, :new
    end
  end

  scope "/", OpensnitchWeb do
    pipe_through [:browser, :redirect_if_user_is_authenticated]

    live_session :redirect_if_user_is_authenticated,
      on_mount: [{OpensnitchWeb.UserAuth, :redirect_if_authenticated}] do
      live "/users/log-in", UserLive.Login, :new
      live "/users/log-in/:token", UserLive.Confirmation, :new
    end

    post "/users/log-in", UserSessionController, :create
  end

  scope "/", OpensnitchWeb do
    pipe_through [:browser, :require_authenticated_user]

    live_session :require_authenticated_user,
      on_mount: [{OpensnitchWeb.UserAuth, :require_authenticated}] do
      live "/users/settings", UserLive.Settings, :edit
      live "/users/settings/confirm-email/:token", UserLive.Settings, :confirm_email
    end

    post "/users/update-password", UserSessionController, :update_password
  end

  scope "/", OpensnitchWeb do
    pipe_through [:browser]

    delete "/users/log-out", UserSessionController, :delete

    live_session :current_user,
      on_mount: [{OpensnitchWeb.UserAuth, :mount_current_scope}] do
      live "/users/confirm/:token", UserLive.Confirmation, :edit
      live "/users/confirm", UserLive.ConfirmationInstructions, :new
    end
  end

  defp enforce_snitch_auth(conn, _opts) do
    case Application.get_env(:opensnitch, :auth_mode, :basic) do
      :none ->
        conn

      :accounts ->
        OpensnitchWeb.UserAuth.require_authenticated_user(conn, [])

      :basic ->
        user = Application.get_env(:opensnitch, :basic_user, "admin")
        pass = Application.get_env(:opensnitch, :basic_password)

        if is_binary(pass) and pass != "" do
          Plug.BasicAuth.basic_auth(conn, username: user, password: pass)
        else
          conn
          |> put_flash(:error, "SNITCH_PASSWORD must be set when AUTH_MODE=basic")
          |> redirect(to: ~p"/")
          |> halt()
        end
    end
  end

  defp require_registration_enabled(conn, _opts) do
    if Application.get_env(:opensnitch, :enable_registration, true) do
      conn
    else
      conn
      |> put_flash(:error, "Registration is currently disabled.")
      |> redirect(to: ~p"/users/log-in")
      |> halt()
    end
  end
end
