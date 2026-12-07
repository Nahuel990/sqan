resource "aws_lb_listener" "admin" {
  load_balancer_arn = var.alb_arn
  port              = 8443
  protocol          = "HTTPS"
  certificate_arn   = var.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = var.admin_tg_arn
  }
}

resource "aws_lb_listener" "plain" {
  load_balancer_arn = var.alb_arn
  port              = 8080
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = var.admin_tg_arn
  }
}

variable "alb_arn" {}
variable "certificate_arn" {}
variable "admin_tg_arn" {}
