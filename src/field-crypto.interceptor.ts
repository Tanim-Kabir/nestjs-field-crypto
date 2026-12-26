import {
  CallHandler,
  ExecutionContext,
  Injectable,
  NestInterceptor,
} from '@nestjs/common';
import { Observable } from 'rxjs';
import { map } from 'rxjs/operators';
import { DECRYPT_FIELDS_KEY } from './decrypt.decorator';
import { FieldCryptoService } from './field-crypto.service';

@Injectable()
export class FieldCryptoInterceptor implements NestInterceptor {
  constructor(private readonly crypto: FieldCryptoService) {}

  intercept(context: ExecutionContext, next: CallHandler): Observable<any> {
    if (!this.crypto.isEnabled() || context.getType() !== 'http') {
      return next.handle();
    }

    const request = context.switchToHttp().getRequest();
    const url = String(request?.originalUrl || request?.url || '');
    if (this.shouldSkip(url)) {
      return next.handle();
    }

    const fields = this.getDecryptFields(context);
    if (!fields.length) {
      return next.handle();
    }

    return next
      .handle()
      .pipe(map((data) => this.crypto.decryptDeep(data, fields)));
  }

  private getDecryptFields(context: ExecutionContext): string[] {
    const handler = context.getHandler?.();
    const handlerFields = handler
      ? Reflect.getMetadata(DECRYPT_FIELDS_KEY, handler)
      : undefined;
    if (Array.isArray(handlerFields)) {
      return handlerFields.map((field) => String(field));
    }

    const controller = context.getClass?.();
    const classFields = controller
      ? Reflect.getMetadata(DECRYPT_FIELDS_KEY, controller)
      : undefined;
    if (Array.isArray(classFields)) {
      return classFields.map((field) => String(field));
    }

    return [];
  }

  private shouldSkip(url: string): boolean {
    return (
      url.includes('/health') ||
      url.includes('/file-serve') ||
      url.includes('/docs')
    );
  }
}
