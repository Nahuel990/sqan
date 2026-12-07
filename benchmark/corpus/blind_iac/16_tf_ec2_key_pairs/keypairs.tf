resource "aws_key_pair" "ci" {
  key_name   = "ci-deployer"
  public_key = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQDEDGiQp6S0GidyLOJ60ipjreBpFsI9uoXD83hy9MOV9luP/C7hpuwER1n5gQkVGTZtP8JggYAvt1uvZUw0nBV+4D/BWmPoL/o5zdPo8i31wbXe5zaNNMkvNTGriwO3D+2lfitCcl9VL00jjGEyfvg5fJczvpEdYvkvzKYHgyuHtr6EzMYvJkDVSHT+OO4RWApisb5XVHbgLahQl3pRIqGeUF8BbLhTkQnu8MeCtfOaMOICgzi+snvKbSk1YbrB/kgyzCbPGaX64s4cd7c3gt5InR5Da82MKbYME0nWScLTmXypcjdOGMWioltyt659wwJTdJV9E0rRhntK6sBw/KXg7JTtOLOXWHgN/c16mNL6JkfHCrjKfpQ9FA1uRVJUg3kM5GISE4uuFrGp2CngGFScuVVz3KbusXu/R3r474RCYWmP65ZYiVuwO26Pp+OkzH2V02VSsHTSffS1hoUnOUQVqqH4+DWusIRGM+71uy5mp6oTPY1DtflT38zmXgGTWEc= deploy@ci"
}

resource "aws_key_pair" "bastion" {
  key_name   = "bastion-ops"
  public_key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPfw04jRS1ScIDnEsIf/Ji/Jb5BPzR5JZ5mecwZJ1KQd ops@bastion"
}
