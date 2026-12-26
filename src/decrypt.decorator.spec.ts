import { DECRYPT_FIELDS_KEY, Decrypt } from './decrypt.decorator';

class UsersController {
  @Decrypt(['password', 'nid'])
  list() {
    return null;
  }
}

describe('Decrypt decorator', () => {
  it('stores the listed response fields on the endpoint handler', () => {
    expect(
      Reflect.getMetadata(DECRYPT_FIELDS_KEY, UsersController.prototype.list),
    ).toEqual(['password', 'nid']);
  });
});
