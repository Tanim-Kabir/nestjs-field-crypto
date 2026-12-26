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
      this.wrapFoundConnection(this.safeGet(Connection));
    } catch (error) {
      this.logger.debug('Default Cassandra connection was not found.');
    }

    this.wrapDiscoveredConnections();
  }

  private wrapDiscoveredConnections(): void {
    const container = (this.moduleRef as any)?.container;
    if (!container || typeof container.getModules !== 'function') {
      return;
    }

    for (const moduleRef of container.getModules().values()) {
      const providers = moduleRef?.providers;
      if (!providers || typeof providers.values !== 'function') {
        continue;
      }

      for (const wrapper of providers.values()) {
        this.wrapFoundConnection(wrapper?.instance);
      }
    }
  }

  private wrapFoundConnection(connection: any): void {
    if (!this.isCassandraConnection(connection)) {
      return;
    }

    this.wrap.wrapConnection(connection);
    this.wrap.wrapLoadedModels(connection);
  }

  private isCassandraConnection(value: any): boolean {
    return Boolean(
      value &&
        typeof value.loadSchema === 'function' &&
        (value.instance ||
          value.orm ||
          typeof value.closeAsync === 'function'),
    );
  }

  private safeGet(token: any): any {
    try {
      return this.moduleRef?.get(token, { strict: false });
    } catch (error) {
      return undefined;
    }
  }
}
