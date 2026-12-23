defmodule StarterWeb.PageController do
  use StarterWeb, :controller

  def home(conn, _params) do
    render(conn, :home)
  end
end
