class SessionsController < ApplicationController
  def create
    user = User.find_by(email: params[:email])&.authenticate(params[:password])
    return head(:unauthorized) unless user

    render json: { token: MobileToken.issue(user) }
  end
end
