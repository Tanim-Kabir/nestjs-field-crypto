import { Global, Module } from '@nestjs/common';
import { APP_INTERCEPTOR } from '@nestjs/core';
import { CassandraCryptoBootstrap } from './cassandra-crypto.bootstrap';
import { FieldCryptoInterceptor } from './field-crypto.interceptor';
import { FieldCryptoService } from './field-crypto.service';

@Global()
@Module({
  providers: [
    FieldCryptoService,
    CassandraCryptoBootstrap,
    {
      provide: APP_INTERCEPTOR,
      useClass: FieldCryptoInterceptor,
    },
  ],
  exports: [FieldCryptoService],
})
export class CryptoModule {}
