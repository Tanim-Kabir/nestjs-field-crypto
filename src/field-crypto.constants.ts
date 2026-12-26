export const FIELD_CRYPTO_PREFIX = 'enc:v1:';

export const FIELD_CRYPTO_SALT = 'nestjs-field-crypto-v1';

export type FieldCryptoType = string;

export const AES_INFO_BY_TYPE: Record<string, string> = {
  password: 'aes:password',
  nid: 'aes:nid',
  dob: 'aes:dob',
};

export const HMAC_INFO_NID = 'hmac:nid';

export function aesInfoForType(type: string): string {
  return AES_INFO_BY_TYPE[type] || `aes:${type}`;
}

export function hmacInfoForType(type: string): string {
  return type === 'nid' ? HMAC_INFO_NID : `hmac:${type}`;
}
