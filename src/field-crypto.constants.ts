export const FIELD_CRYPTO_PREFIX = 'enc:v1:';

export const FIELD_CRYPTO_SALT = 'upg-field-encryption-v1';

export type FieldCryptoType = string;

export const LEGACY_AES_INFO_BY_TYPE: Record<string, string> = {
  password: 'upg:aes:password',
  nid: 'upg:aes:nid',
  dob: 'upg:aes:dob',
};

export const LEGACY_HMAC_INFO_BY_TYPE: Record<string, string> = {
  nid: 'upg:hmac:nid',
};

export const AES_INFO_BY_TYPE = LEGACY_AES_INFO_BY_TYPE;
export const HMAC_INFO_NID = LEGACY_HMAC_INFO_BY_TYPE.nid;

export function aesInfoForType(type: string): string {
  return LEGACY_AES_INFO_BY_TYPE[type] || `upg:aes:${type}`;
}

export function hmacInfoForType(type: string): string {
  return LEGACY_HMAC_INFO_BY_TYPE[type] || `upg:hmac:${type}`;
}
