import { Injectable, UnauthorizedException } from '@nestjs/common';
import { JwtService } from '@nestjs/jwt';

export interface Principal {
  sub: string;
  tenant: string;
}

@Injectable()
export class AuthService {
  constructor(private readonly jwt: JwtService) {}

  async issue(p: Principal): Promise<string> {
    return this.jwt.signAsync({ sub: p.sub, tenant: p.tenant });
  }

  async check(token: string): Promise<Principal> {
    try {
      return await this.jwt.verifyAsync<Principal>(token);
    } catch {
      throw new UnauthorizedException();
    }
  }
}
