resource "aws_lb_listener" "web" {
  protocol   = "HTTPS"
  # shorline: was ELBSecurityPolicy-TLS13-1-2-Res-2021-06; same TLS versions plus hybrid PQ key exchange
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"
}

resource "aws_lb_listener" "legacy" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-2016-08"
}

resource "aws_lb_listener" "done" {
  protocol   = "HTTPS"
  ssl_policy = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
}

resource "aws_api_gateway_domain_name" "not_a_listener" {
  ssl_policy = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
