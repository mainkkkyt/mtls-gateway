import { Module } from '@nestjs/common';

import { TelegramApprovalService } from '../approval/telegram-approval.service';
import { AuditDbService } from '../audit/audit-db.service';
import { GATEWAY_CONFIG, loadConfig } from '../config';
import { MtlsGatewayService } from '../pg-proxy/mtls-gateway.service';
import { CertRegistryService } from '../registry/cert-registry.service';

@Module({
  providers: [
    { provide: GATEWAY_CONFIG, useFactory: () => loadConfig() },
    AuditDbService,
    CertRegistryService,
    TelegramApprovalService,
    MtlsGatewayService,
  ],
})
export class AppModule {}
