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


  pipeline :snitch_auth do
    plug :enforce_snitch_auth
  end

  defp enforce_snitch_auth(conn, _opts) do
    case Application.get_env(:opensnitch, :auth_mode, :basic) do
      :accounts ->
        require_authenticated_user(conn, [])

      :basic ->
        creds = Application.fetch_env!(:opensnitch, :basic_auth)
        Plug.BasicAuth.basic_auth(conn, creds)

      :none ->
        conn
    end
  end

  scope "/", OpensnitchWeb do
    pipe_through [:browser, :snitch_auth]

    get "/", PageController, :home

    live_session :snitch_protected,
      on_mount: [{OpensnitchWeb.SnitchAuthHook, :check_auth}] do
      live "/snitch", ConnectionsLive, :index
    end
  end


  # Other scopes may use custom stacks.
  # scope "/api", OpensnitchWeb do
  #   pipe_through :api
  # end

  # Enable LiveDashboard and Swoosh mailbox preview in development
  if Application.compile_env(:opensnitch, :dev_routes) do
    # If you want to use the LiveDashboard in production, you should put
    # it behind authentication and allow only admins to access it.
    # If your application does not have an admins-only section yet,
    # you can use Plug.BasicAuth to set up some basic authentication
    # as long as you are also using SSL (which you should anyway).
    import Phoenix.LiveDashboard.Router

    scope "/dev" do
      pipe_through :browser

      live_dashboard "/dashboard", metrics: OpensnitchWeb.Telemetry
      forward "/mailbox", Plug.Swoosh.MailboxPreview
    end
  end

  ## Authentication routes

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

    live_session :current_user,
      on_mount: [{OpensnitchWeb.UserAuth, :mount_current_scope}] do
      live "/users/register", UserLive.Registration, :new
      live "/users/log-in", UserLive.Login, :new
      live "/users/log-in/:token", UserLive.Confirmation, :new
    end

    post "/users/log-in", UserSessionController, :create
    delete "/users/log-out", UserSessionController, :delete
  end
end
