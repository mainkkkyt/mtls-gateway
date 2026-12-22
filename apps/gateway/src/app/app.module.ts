import { Module } from '@nestjs/common';

import { GATEWAY_CONFIG, loadConfig } from '../config';
import { MtlsGatewayService } from '../pg-proxy/mtls-gateway.service';

@Module({
  providers: [
    { provide: GATEWAY_CONFIG, useFactory: () => loadConfig() },
    MtlsGatewayService,
  ],
})
export class AppModule {}
