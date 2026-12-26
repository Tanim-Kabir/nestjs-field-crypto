import { SetMetadata } from '@nestjs/common';

export const DECRYPT_FIELDS_KEY = 'nestjs-field-crypto:decrypt-fields';

export function Decrypt(fields: string[]): MethodDecorator & ClassDecorator {
  const normalized = Array.isArray(fields)
    ? fields.map((field) => String(field)).filter((field) => field.length > 0)
    : [];
  return SetMetadata(DECRYPT_FIELDS_KEY, normalized);
}
