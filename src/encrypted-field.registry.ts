import 'reflect-metadata';

export const ENCRYPTED_FIELDS_METADATA = 'nestjs-field-crypto:encrypted-fields';
export const ENCRYPTED_ENTITY_CLASS = Symbol.for(
  'nestjs-field-crypto.entityClass',
);
export const ENCRYPTED_MODEL_FIELDS = Symbol.for('nestjs-field-crypto.fields');

const ENTITY_NAME_KEY = 'cassandra:entityName';
const OPTIONS_KEY = 'cassandra:options';

export type EncryptedFieldMeta = {
  property: string;
  type: string;
  hmacField?: string;
};

export class EncryptedFieldRegistry {
  private static readonly entities = new Set<Function>();

  public static registerEntity(entity: Function): void {
    if (entity) {
      this.entities.add(entity);
    }
  }

  public static addField(entity: Function, field: EncryptedFieldMeta): void {
    if (!entity || !field?.property) {
      return;
    }

    this.registerEntity(entity);
    const existing = this.getFieldsForEntity(entity).filter(
      (item) => item.property !== field.property,
    );
    existing.push(field);
    Reflect.defineMetadata(ENCRYPTED_FIELDS_METADATA, existing, entity);
  }

  public static getFieldsForEntity(entity: Function): EncryptedFieldMeta[] {
    if (!entity) {
      return [];
    }

    const fields = Reflect.getMetadata(ENCRYPTED_FIELDS_METADATA, entity);
    return Array.isArray(fields) ? fields.map((field) => ({ ...field })) : [];
  }

  public static getAllFields(): EncryptedFieldMeta[] {
    const byName = new Map<string, EncryptedFieldMeta>();
    for (const entity of this.entities) {
      for (const field of this.getFieldsForEntity(entity)) {
        byName.set(field.property, field);
      }
    }
    return Array.from(byName.values());
  }

  public static getFieldByName(
    fieldName: string,
  ): EncryptedFieldMeta | undefined {
    return this.getAllFields().find((field) => field.property === fieldName);
  }

  public static resolveForModel(model: any): EncryptedFieldMeta[] {
    if (!model) {
      return this.getAllFields();
    }

    const attached = model[ENCRYPTED_ENTITY_CLASS];
    if (typeof attached === 'function') {
      const attachedFields = this.getFieldsForEntity(attached);
      if (attachedFields.length) {
        return attachedFields;
      }
    }

    const tableName =
      typeof model.get_table_name === 'function'
        ? String(model.get_table_name() || '')
        : '';
    const modelName = String(
      model.name || model.model_name || model._name || '',
    );

    for (const entity of this.entities) {
      const fields = this.getFieldsForEntity(entity);
      if (!fields.length) {
        continue;
      }

      const entityTable = this.getEntityTableName(entity);
      const entityName = entity.name;
      const cassandraName = Reflect.getMetadata(ENTITY_NAME_KEY, entity.prototype);

      if (
        (tableName && entityTable && tableName === entityTable) ||
        (modelName && (modelName === entityName || modelName === cassandraName))
      ) {
        return fields;
      }
    }

    return this.getAllFields();
  }

  public static bindModel(model: any, entity?: Function): EncryptedFieldMeta[] {
    if (!model) {
      return [];
    }

    if (typeof entity === 'function') {
      model[ENCRYPTED_ENTITY_CLASS] = entity;
    }

    const fields = this.resolveForModel(model);
    model[ENCRYPTED_MODEL_FIELDS] = fields;
    return fields;
  }

  public static getBoundFields(model: any): EncryptedFieldMeta[] {
    if (model && Array.isArray(model[ENCRYPTED_MODEL_FIELDS])) {
      return model[ENCRYPTED_MODEL_FIELDS];
    }
    return this.bindModel(model);
  }

  public static reset(): void {
    this.entities.clear();
  }

  private static getEntityTableName(entity: Function): string | undefined {
    const options = Reflect.getMetadata(OPTIONS_KEY, entity.prototype) || {};
    return options.table_name;
  }
}
