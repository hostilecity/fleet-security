module Demo
  # The demo's sign-in (UX-DEMO #546): one button, no password and no Google account, because everything behind it is example data on a
  # demo database. It takes the place of the sign-in page, since Google sign-in has no client to use there.
  #
  # It does not exist on a real server. Only config/environments/development.rb adds this folder and its routes, and only when bin/demo
  # asks; the production image has neither. It refuses besides anything but a demo database (FleetDemo.guard!).
  class SignInsController < ApplicationController
    allow_unauthenticated_access
    layout "door"

    before_action { FleetDemo.guard! }

    def new
      redirect_to root_path if session[:operator_session_token] && operator_from_session
    end

    def create
      return_to = session[:return_to] # start_session resets the session
      start_session(FleetDemo::Operators.lead)
      redirect_to safe_return_path?(return_to) ? return_to : root_path
    end
  end
end
