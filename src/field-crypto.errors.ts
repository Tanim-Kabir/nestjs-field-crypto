export class FieldCryptoError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'FieldCryptoError';
  }
}

export function requireFieldType(type: unknown): string {
  const value = String(type || '').trim();
  if (!value) {
    throw new FieldCryptoError(
      'Encryption type is required. Example: @Encrypted("password").',
    );
  }
  return value;
}

export function requireTypeMatchesColumn(type: string, column?: string): void {
  const columnName = String(column || '').trim();
  if (!columnName) {
    return;
  }

  if (type !== columnName) {
    throw new FieldCryptoError(
      `Encryption type "${type}" must match the column name "${columnName}".`,
    );
  }
}

export function decryptErrorMessage(
  field: string | undefined,
  ciphertext: unknown,
  table?: string,
): string {
  return withCiphertextAndTable(
    `Cannot decrypt ${fieldLabel(field)}. The ciphertext was changed or cannot be opened with this key.`,
    ciphertext,
    table,
  );
}

export function malformedCiphertextMessage(
  field: string | undefined,
  ciphertext: unknown,
  table?: string,
): string {
  return withCiphertextAndTable(
    `Cannot decrypt ${fieldLabel(field)}. The stored value is not valid enc:v1 ciphertext.`,
    ciphertext,
    table,
  );
}

function fieldLabel(field?: string): string {
  return field ? `"${field}"` : 'the encrypted value';
}

function withCiphertextAndTable(
  message: string,
  ciphertext: unknown,
  table?: string,
): string {
  const parts = [`${message} Ciphertext: ${String(ciphertext)}.`];
  if (table) {
    parts.push(`Table: ${table}.`);
  }
  return parts.join(' ');
}
