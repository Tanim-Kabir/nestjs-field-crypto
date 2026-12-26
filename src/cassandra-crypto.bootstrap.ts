import {
  Injectable,
  Logger,
  OnApplicationBootstrap,
  Optional,
} from '@nestjs/common';
import { ModuleRef } from '@nestjs/core';
import { FieldCryptoService } from './field-crypto.service';
import { CassandraCryptoWrap } from './cassandra-crypto.wrap';

@Injectable()
export class CassandraCryptoBootstrap implements OnApplicationBootstrap {
  private readonly logger = new Logger(CassandraCryptoBootstrap.name);
  private readonly wrap: CassandraCryptoWrap;

  constructor(
    private readonly crypto: FieldCryptoService,
    @Optional() private readonly moduleRef?: ModuleRef,
  ) {
    this.wrap = new CassandraCryptoWrap(crypto);
    this.install();
  }

  public onApplicationBootstrap(): void {
    this.install();
    this.wrapExistingConnections();
  }

  private install(): void {
    if (!this.crypto.isEnabled()) {
      return;
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const cassandraPackage = require('@iaminfinity/express-cassandra');
      this.wrap.install(cassandraPackage);
    } catch (error) {
      this.logger.warn(
        'Cassandra package is not available; repository wrap skipped.',
      );
    }
  }

  private wrapExistingConnections(): void {
    if (!this.crypto.isEnabled() || !this.moduleRef) {
      return;
    }

    try {
      // eslint-disable-next-line @typescript-eslint/no-var-requires
      const { Connection } = require('@iaminfinity/express-cassandra');
      const connection = this.moduleRef.get(Connection, { strict: false });
      if (connection) {
        this.wrap.wrapConnection(connection);
        this.wrap.wrapLoadedModels(connection);
      }

      for (const token of [
        'UPGConnection',
        'upgConnection',
        'FORM_BUILDERConnection',
        'form_builderConnection',
        'UPG_MEALConnection',
        'upg_mealConnection',
        'IDP_MISConnection',
        'idp_misConnection',
        'idp_mis_form_builderConnection',
        'participantsConnection',
      ]) {
        try {
          const named = this.moduleRef.get(token, { strict: false });
          if (named) {
            this.wrap.wrapConnection(named);
            this.wrap.wrapLoadedModels(named);
          }
        } catch (error) {
          // Named connections are optional per service.
        }
      }
    } catch (error) {
      this.logger.debug('Default Cassandra connection was not found.');
    }
  }
}
