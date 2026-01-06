import {
  Injectable,
  CanActivate,
  ExecutionContext,
  HttpException,
  HttpStatus,
} from '@nestjs/common';
import { Reflector } from '@nestjs/core';
import { AuthService } from '@/endpoints/auth/auth.service';
import { Request } from 'express';

export enum EAUTH_MODE {
  PUBLIC = 'public', // Публичный доступ, авторизация не требуется
  OPTIONAL = 'optional', // Публичный доступ, но авторизация опциональна (для статистики)
  AUTHENTICATED = 'authenticated', // Требуется авторизация
  ADMIN = 'admin', // Требуется авторизация + админские права
}

export const AUTH_MODE_KEY = 'authMode';

@Injectable()
export class AuthGuard implements CanActivate {
  constructor(
    private readonly authService: AuthService,
    private readonly reflector: Reflector,
  ) {}

  async canActivate(context: ExecutionContext): Promise<boolean> {
    const authMode =
      this.reflector.get<EAUTH_MODE>(AUTH_MODE_KEY, context.getHandler()) ||
      EAUTH_MODE.PUBLIC;

    // Для публичных эндпоинтов просто пропускаем
    if (authMode === EAUTH_MODE.PUBLIC) {
      return true;
    }

    const request = context.switchToHttp().getRequest<Request>();
    const user = await this.authService.getUserFromTokens(request);

    // Добавляем информацию о пользователе в request для использования в контроллере
    request['userAuth'] = user;

    switch (authMode) {
      case EAUTH_MODE.OPTIONAL:
        // Для опциональной авторизации всегда пропускаем, но пользователь может быть undefined
        return true;

      case EAUTH_MODE.AUTHENTICATED:
        if (!user?.user) {
          throw new HttpException(
            {
              message: 'Только для авторизованных пользователей.',
              info: { type: 'auth' },
            },
            HttpStatus.UNAUTHORIZED,
          );
        }
        return true;

      case EAUTH_MODE.ADMIN:
        if (!user?.user) {
          throw new HttpException(
            {
              message: 'Только для авторизованных пользователей.',
              info: { type: 'auth' },
            },
            HttpStatus.UNAUTHORIZED,
          );
        }
        if (user.user.role !== 'god') {
          throw new HttpException(
            { message: 'Недостаточно прав доступа.', info: { type: 'admin' } },
            HttpStatus.FORBIDDEN,
          );
        }
        return true;

      default:
        return false;
    }
  }
}
