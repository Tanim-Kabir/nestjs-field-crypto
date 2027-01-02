import { FieldCryptoService } from './field-crypto.service';
import {
  EncryptedFieldMeta,
  EncryptedFieldRegistry,
} from './encrypted-field.registry';
import { clonePlain, isEncryptedValue } from './field-crypto.utils';

const WRAPPED = Symbol.for('nestjs-field-crypto.wrapped');

export type FieldCryptoDecryptOption = boolean | string[];

export type FieldCryptoQueryOptions = {
  decrypt?: FieldCryptoDecryptOption;
  [key: string]: any;
};

type HmacMatch = {
  field: string;
  type: string;
  plain: string;
};

type QueryRewrite = {
  query: any;
  options: any;
  hmacMatches: HmacMatch[];
  usedHmac: boolean;
  decryptFields: EncryptedFieldMeta[];
};

export class CassandraCryptoWrap {
  constructor(private readonly crypto: FieldCryptoService) {}

  public install(cassandraPackage: any): void {
    if (!this.crypto.isEnabled() || !cassandraPackage) {
      return;
    }

    this.patchRepository(cassandraPackage.Repository);
    this.patchConnection(cassandraPackage.Connection);
  }

  public wrapConnection(connection: any): void {
    if (!connection || connection[WRAPPED]) {
      return;
    }

    connection[WRAPPED] = true;
    this.wrapLoadedModels(connection);

    if (typeof connection.loadSchema === 'function') {
      const originalLoadSchema = connection.loadSchema.bind(connection);
      connection.loadSchema = (...args: any[]) => {
        const model = originalLoadSchema(...args);
        this.wrapModel(model, connection);
        return model;
      };
    }
  }

  private patchConnection(ConnectionCtor: any): void {
    if (!ConnectionCtor || ConnectionCtor[WRAPPED]) {
      return;
    }

    ConnectionCtor[WRAPPED] = true;
    const wrap = this;
    const originalCreate = ConnectionCtor;
    // Instances are wrapped after construction via loadSchema patch on each connection.
    if (originalCreate?.prototype?.loadSchema) {
      const proto = originalCreate.prototype;
      if (!proto.loadSchema[WRAPPED]) {
        const originalLoadSchema = proto.loadSchema;
        proto.loadSchema = function (...args: any[]) {
          const model = originalLoadSchema.apply(this, args);
          wrap.wrapModel(model, this);
          return model;
        };
        proto.loadSchema[WRAPPED] = true;
      }
    }
  }

  private patchRepository(RepositoryCtor: any): void {
    if (!RepositoryCtor?.prototype || RepositoryCtor.prototype[WRAPPED]) {
      return;
    }

    const proto = RepositoryCtor.prototype;
    proto[WRAPPED] = true;
    const wrap = this;

    const wrapFind = (methodName: 'find' | 'findOne' | 'findOneOrFail' | 'findAndCount') => {
      const original = proto[methodName];
      proto[methodName] = function (query: any, options: any = {}) {
        wrap.wrapModel(this.model, this.model?._connection, this.target);
        return original.call(this, query, options);
      };
    };

    wrapFind('find');
    wrapFind('findOne');
    wrapFind('findOneOrFail');
    wrapFind('findAndCount');

    const originalSave = proto.save;
    proto.save = function (entity: any, options: any = {}) {
      wrap.wrapModel(this.model, this.model?._connection, this.target);
      return originalSave.call(this, entity, options);
    };

    const originalUpdate = proto.update;
    proto.update = function (query: any, updateValue: any, options: any = {}) {
      wrap.wrapModel(this.model, this.model?._connection, this.target);
      return originalUpdate.call(this, query, updateValue, options);
    };

    const originalStream = proto.stream;
    proto.stream = function (query: any, options: any = {}) {
      wrap.wrapModel(this.model, this.model?._connection, this.target);
      return originalStream.call(this, query, options);
    };

    const originalEachRow = proto.eachRow;
    proto.eachRow = function (query: any, options: any = {}) {
      wrap.wrapModel(this.model, this.model?._connection, this.target);
      return originalEachRow.call(this, query, options);
    };
  }

  public wrapLoadedModels(connection: any): void {
    const models = connection?.instance || connection?.orm?.models || {};
    for (const model of Object.values(models)) {
      this.wrapModel(model, connection);
    }
  }

  public wrapModel(model: any, connection?: any, entity?: Function): void {
    if (!model || !this.crypto.isEnabled()) {
      return;
    }

    EncryptedFieldRegistry.bindModel(model, entity);

    if (model[WRAPPED]) {
      return;
    }

    model[WRAPPED] = true;
    const wrap = this;
    const conn = connection || model._connection;

    this.wrapAsyncFinder(model, 'findAsync', conn, true);
    this.wrapAsyncFinder(model, 'findOneAsync', conn, false);
    this.wrapUpdate(model, conn);
    this.wrapStream(model, conn);
    this.wrapEachRow(model, conn);
    this.wrapBatch(model);

    if (model.prototype) {
      this.wrapInstanceSave(model, conn);
    }
  }

  private wrapAsyncFinder(
    model: any,
    methodName: 'findAsync' | 'findOneAsync',
    connection: any,
    isMany: boolean,
  ): void {
    if (typeof model[methodName] !== 'function' || model[methodName][WRAPPED]) {
      return;
    }

    const original = model[methodName].bind(model);
    const wrap = this;
    const wrapped = async function (query: any, options: any = {}) {
      const rewrite = wrap.rewriteQuery(query, options, model);
      let result = await original(rewrite.query, rewrite.options);

      if (rewrite.usedHmac && wrap.isEmptyResult(result, isMany)) {
        result = await original(
          query,
          wrap.fallbackQueryOptions(query, options, model, rewrite),
        );
      }

      const decrypted = wrap.decryptResult(result, model, rewrite.decryptFields);
      return wrap.filterByHmac(decrypted, rewrite, isMany, model);
    };
    wrapped[WRAPPED] = true;
    model[methodName] = wrapped;
  }

  private wrapUpdate(model: any, connection: any): void {
    if (typeof model.updateAsync !== 'function' || model.updateAsync[WRAPPED]) {
      return;
    }

    const original = model.updateAsync.bind(model);
    const wrap = this;
    const wrapped = async function (
      query: any,
      updateValue: any,
      options: any = {},
    ) {
      const rewrite = wrap.rewriteQuery(query, options, model);
      const encryptedUpdate = wrap.encryptPayloadSync(
        clonePlain(updateValue),
        model,
      );
      return original(rewrite.query, encryptedUpdate, rewrite.options);
    };
    wrapped[WRAPPED] = true;
    model.updateAsync = wrapped;

    if (typeof model.update === 'function' && !model.update[WRAPPED]) {
      const originalUpdate = model.update.bind(model);
      const wrappedUpdate = function (...args: any[]) {
        const callback = typeof args[args.length - 1] === 'function' ? args.pop() : null;
        const query = args[0];
        const updateValue = args[1];
        const options = args[2] && typeof args[2] !== 'function' ? args[2] : {};
        const encryptedUpdate = wrap.encryptPayloadSync(
          clonePlain(updateValue),
          model,
        );
        const rewrite = wrap.rewriteQuery(query, options, model);
        if (callback) {
          originalUpdate(rewrite.query, encryptedUpdate, rewrite.options, callback);
        } else {
          originalUpdate(rewrite.query, encryptedUpdate, rewrite.options);
        }
      };
      wrappedUpdate[WRAPPED] = true;
      model.update = wrappedUpdate;
    }
  }

  private wrapStream(model: any, connection: any): void {
    if (typeof model.stream !== 'function' || model.stream[WRAPPED]) {
      return;
    }

    const original = model.stream.bind(model);
    const wrap = this;
    const wrapped = function (
      query: any,
      options: any,
      reader: (reader: any) => void,
      done: (err: Error) => void,
    ) {
      const rewrite = wrap.rewriteQuery(query, options, model);
      const wrappedReader = (streamReader: any) => {
        const originalReadRow = streamReader.readRow.bind(streamReader);
        streamReader.readRow = () => {
          const row = originalReadRow();
          return row
            ? wrap.decryptResult(row, model, rewrite.decryptFields)
            : row;
        };
        reader(streamReader);
      };
      return original(rewrite.query, rewrite.options, wrappedReader, done);
    };
    wrapped[WRAPPED] = true;
    model.stream = wrapped;
  }

  private wrapEachRow(model: any, connection: any): void {
    if (typeof model.eachRow !== 'function' || model.eachRow[WRAPPED]) {
      return;
    }

    const original = model.eachRow.bind(model);
    const wrap = this;
    const wrapped = function (
      query: any,
      options: any,
      onRow: (n: any, row: any) => void,
      done: (err: Error, result: any) => void,
    ) {
      const rewrite = wrap.rewriteQuery(query, options, model);
      return original(
        rewrite.query,
        rewrite.options,
        (n: any, row: any) =>
          onRow(n, wrap.decryptResult(row, model, rewrite.decryptFields)),
        done,
      );
    };
    wrapped[WRAPPED] = true;
    model.eachRow = wrapped;
  }

  private wrapBatch(model: any): void {
    if (
      typeof model.execute_batchAsync !== 'function' ||
      model.execute_batchAsync[WRAPPED]
    ) {
      return;
    }

    // Batch payloads are produced by save({ return_query: true }) after instance encryption.
    model.execute_batchAsync[WRAPPED] = true;
  }

  private wrapInstanceSave(model: any, connection: any): void {
    const proto = model.prototype;
    if (!proto || proto[WRAPPED]) {
      return;
    }

    proto[WRAPPED] = true;
    const wrap = this;

    const wrapSaveMethod = (methodName: 'save' | 'saveAsync') => {
      if (typeof proto[methodName] !== 'function' || proto[methodName][WRAPPED]) {
        return;
      }

      const original = proto[methodName];
      const wrapped = function (...args: any[]) {
        const instance = this;
        const snapshot = wrap.snapshotSensitive(instance);
        wrap.encryptPayloadSync(instance, model);

        try {
          const result = original.apply(instance, args);
          if (result && typeof result.then === 'function') {
            return result.then(
              (value: any) => {
                wrap.restoreSensitive(instance, snapshot);
                return wrap.decryptResult(value, model);
              },
              (error: any) => {
                wrap.restoreSensitive(instance, snapshot);
                throw error;
              },
            );
          }

          wrap.restoreSensitive(instance, snapshot);
          return wrap.decryptResult(result, model);
        } catch (error) {
          wrap.restoreSensitive(instance, snapshot);
          throw error;
        }
      };
      wrapped[WRAPPED] = true;
      proto[methodName] = wrapped;
    };

    wrapSaveMethod('save');
    wrapSaveMethod('saveAsync');
  }

  public resolveDecryptFields(
    options: any,
    model?: any,
  ): EncryptedFieldMeta[] {
    const bound = EncryptedFieldRegistry.getBoundFields(model);
    const decrypt = options?.decrypt;

    if (decrypt === true) {
      return bound;
    }

    if (decrypt === undefined) {
      return [];
    }

    if (decrypt === false || (Array.isArray(decrypt) && decrypt.length === 0)) {
      return [];
    }

    if (Array.isArray(decrypt)) {
      const wanted = new Set(decrypt.map((field) => String(field)));
      return bound.filter((field) => wanted.has(field.property));
    }

    return bound;
  }

  public stripDecryptOption(options: any = {}): any {
    if (
      !options ||
      typeof options !== 'object' ||
      !Object.prototype.hasOwnProperty.call(options, 'decrypt')
    ) {
      return options || {};
    }

    const next = { ...options };
    delete next.decrypt;
    return next;
  }

  private rewriteQuery(query: any, options: any = {}, model?: any): QueryRewrite {
    const decryptFields = this.resolveDecryptFields(options, model);
    const sanitizedOptions = this.stripDecryptOption(options);

    if (!this.crypto.isEnabled() || !query || typeof query !== 'object') {
      return {
        query,
        options: sanitizedOptions,
        hmacMatches: [],
        usedHmac: false,
        decryptFields,
      };
    }

    const nextQuery = { ...query };
    const hmacMatches: HmacMatch[] = [];
    const hmacFields = EncryptedFieldRegistry.getBoundFields(model).filter(
      (field) => field.hmacField,
    );

    for (const field of hmacFields) {
      const value = nextQuery[field.property];
      if (typeof value !== 'string' || !value || isEncryptedValue(value)) {
        continue;
      }

      const hmac = this.crypto.hmac(value, field.type, field.property);
      if (!field.hmacField || !hmac) {
        continue;
      }

      hmacMatches.push({
        field: field.property,
        type: field.type,
        plain: value,
      });
      delete nextQuery[field.property];
      nextQuery[field.hmacField] = hmac;
    }

    return {
      query: nextQuery,
      options: sanitizedOptions,
      hmacMatches,
      usedHmac: hmacMatches.length > 0,
      decryptFields,
    };
  }

  private fallbackQueryOptions(
    query: any,
    options: any,
    model: any,
    rewrite: QueryRewrite,
  ): any {
    const next = this.stripDecryptOption(options);
    const viewName = next?.materialized_view;
    if (!viewName || !rewrite.hmacMatches.length) {
      return next;
    }

    const views = model?._properties?.schema?.materialized_views;
    if (!views || !views[viewName]) {
      return next;
    }

    const plaintextFields = rewrite.hmacMatches.map((match) => match.field);
    if (this.viewSupportsFields(views[viewName], plaintextFields)) {
      return next;
    }

    const replacement = Object.keys(views).find((name) =>
      this.viewSupportsFields(views[name], plaintextFields),
    );
    const fallback = { ...next };
    if (replacement) {
      fallback.materialized_view = replacement;
      return fallback;
    }

    delete fallback.materialized_view;
    fallback.allow_filtering = true;
    return fallback;
  }

  private viewSupportsFields(view: any, fields: string[]): boolean {
    const keys = this.viewPartitionKeys(view);
    return fields.every((field) => keys.includes(field));
  }

  private viewPartitionKeys(view: any): string[] {
    const key = view?.key;
    if (!Array.isArray(key) || !key.length) {
      return [];
    }
    if (Array.isArray(key[0])) {
      return [...key[0], ...key.slice(1)].map((item) => String(item));
    }
    return key.map((item) => String(item));
  }

  private encryptPayloadSync(payload: any, model?: any): any {
    if (!payload || typeof payload !== 'object') {
      return payload;
    }

    return this.crypto.encryptRecord(
      payload,
      EncryptedFieldRegistry.getBoundFields(model),
      this.tableName(model),
    );
  }

  private decryptResult(
    result: any,
    model?: any,
    fields?: EncryptedFieldMeta[],
  ): any {
    if (!result) {
      return result;
    }

    const decryptFields =
      fields === undefined
        ? EncryptedFieldRegistry.getBoundFields(model)
        : fields;
    if (!decryptFields.length) {
      return result;
    }

    const table = this.tableName(model);
    if (Array.isArray(result)) {
      return result.map((row) =>
        this.crypto.decryptRecord(row, decryptFields, table),
      );
    }

    if (typeof result === 'object') {
      return this.crypto.decryptRecord(result, decryptFields, table);
    }

    return result;
  }

  private filterByHmac(
    result: any,
    rewrite: QueryRewrite,
    isMany: boolean,
    model?: any,
  ): any {
    if (!rewrite.hmacMatches.length || !result) {
      return result;
    }

    const table = this.tableName(model);
    const matches = (row: any) => {
      if (!row) {
        return false;
      }

      return rewrite.hmacMatches.every((match) => {
        let current = row[match.field];
        if (isEncryptedValue(current)) {
          current = this.crypto.decrypt(
            current,
            match.type,
            match.field,
            table,
          );
        }
        return current === match.plain;
      });
    };

    if (isMany) {
      return Array.isArray(result) ? result.filter(matches) : result;
    }

    return matches(result) ? result : null;
  }

  private tableName(model?: any): string | undefined {
    if (model && typeof model.get_table_name === 'function') {
      const name = String(model.get_table_name() || '').trim();
      return name || undefined;
    }
    return undefined;
  }

  private isEmptyResult(result: any, isMany: boolean): boolean {
    if (isMany) {
      return !result || (Array.isArray(result) && result.length === 0);
    }
    return result === null || result === undefined;
  }

  private snapshotSensitive(instance: any): Record<string, unknown> {
    const snapshot: Record<string, unknown> = {};
    if (!instance || typeof instance !== 'object') {
      return snapshot;
    }

    for (const key of Object.keys(instance)) {
      snapshot[key] = instance[key];
    }
    return snapshot;
  }

  private restoreSensitive(instance: any, snapshot: Record<string, unknown>): void {
    if (!instance || !snapshot) {
      return;
    }

    for (const key of Object.keys(snapshot)) {
      instance[key] = snapshot[key];
    }
  }
}
