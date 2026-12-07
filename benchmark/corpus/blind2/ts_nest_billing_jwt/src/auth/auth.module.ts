import { Module } from '@nestjs/common';
import { ConfigModule, ConfigService } from '@nestjs/config';
import { JwtModule } from '@nestjs/jwt';
import { readFileSync } from 'fs';
import { AuthService } from './auth.service';

@Module({
  imports: [
    ConfigModule.forRoot(),
    JwtModule.registerAsync({
      imports: [ConfigModule],
      inject: [ConfigService],
      useFactory: (cfg: ConfigService) => ({
        privateKey: readFileSync(cfg.getOrThrow<string>('JWT_PRIVATE_KEY_PATH')),
        publicKey: readFileSync(cfg.getOrThrow<string>('JWT_PUBLIC_KEY_PATH')),
        signOptions: { algorithm: cfg.get('JWT_ALG', 'ES384'), expiresIn: '10m' },
        verifyOptions: { algorithms: [cfg.get('JWT_ALG', 'ES384')] },
      }),
    }),
  ],
  providers: [AuthService],
  exports: [AuthService],
})
export class AuthModule {}
