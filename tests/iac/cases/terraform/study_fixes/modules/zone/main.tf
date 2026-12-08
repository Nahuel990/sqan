variable "dnssec_config" {
  default = {}
}

variable "key_specs" {
  default = {}
}

resource "google_dns_managed_zone" "off" {
  name     = "off"
  dns_name = "off.example.com."
  dynamic "dnssec_config" {
    for_each = length(var.dnssec_config) == 0 ? [] : [var.dnssec_config]
    content {
      state = "on"
    }
  }
}

resource "google_dns_managed_zone" "on" {
  name     = "on"
  dns_name = "on.example.com."
  dnssec_config {
    state = "on"
    default_key_specs {
      algorithm  = lookup(var.key_specs, "algorithm", "rsasha256")
      key_type   = "keySigning"
      key_length = 2048
    }
    default_key_specs {
      algorithm = "ecdsap256sha256"
      key_type  = "zoneSigning"
    }
  }
}

resource "google_dns_managed_zone" "disabled" {
  name     = "disabled"
  dns_name = "disabled.example.com."
  dnssec_config {
    state = "off"
    default_key_specs {
      algorithm = "rsasha1"
      key_type  = "keySigning"
    }
  }
}
