defmodule OpensnitchWeb.PageController do
  use OpensnitchWeb, :controller

  def home(conn, _params) do
    render(conn, :home)
  end
end
