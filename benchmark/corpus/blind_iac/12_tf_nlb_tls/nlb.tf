resource "aws_lb_listener" "tls" {
  load_balancer_arn = var.nlb_arn
  port              = 443
  protocol          = "TLS"
  ssl_policy        = var.tls_policy
  certificate_arn   = var.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = var.tg_arn
  }
}

resource "aws_lb_listener" "tls_legacy" {
  count             = var.enable_legacy_port ? 1 : 0
  load_balancer_arn = var.nlb_arn
  port              = 8443
  protocol          = "TLS"
  ssl_policy        = "ELBSecurityPolicy-2016-08"
  certificate_arn   = var.certificate_arn

  default_action {
    type             = "forward"
    target_group_arn = var.tg_arn
  }
}

variable "nlb_arn" {}
variable "certificate_arn" {}
variable "tg_arn" {}
