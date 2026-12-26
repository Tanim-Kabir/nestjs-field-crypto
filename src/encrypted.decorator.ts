import 'reflect-metadata';
import {
  EncryptedFieldMeta,
  EncryptedFieldRegistry,
} from './encrypted-field.registry';
import {
  requireFieldType,
  requireTypeMatchesColumn,
} from './field-crypto.errors';

export type EncryptedOptions = {
  type: string;
  hmacField?: string;
};

export function Encrypted(
  typeOrOptions: string | EncryptedOptions,
): PropertyDecorator {
  const options: EncryptedOptions =
    typeof typeOrOptions === 'string'
      ? { type: typeOrOptions }
      : typeOrOptions;
  const type = requireFieldType(options.type);
  const hmacField = options.hmacField
    ? String(options.hmacField).trim()
    : undefined;

  return (target: object, propertyKey: string | symbol) => {
    const property = String(propertyKey);
    requireTypeMatchesColumn(type, property);
    const entity = (target as { constructor: Function }).constructor;
    const field: EncryptedFieldMeta = {
      property,
      type,
      hmacField: hmacField || undefined,
    };
    EncryptedFieldRegistry.addField(entity, field);
  };
}
