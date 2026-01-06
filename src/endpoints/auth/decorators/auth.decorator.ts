import { SetMetadata } from '@nestjs/common';
import {
  EAUTH_MODE,
  AUTH_MODE_KEY,
} from '@/endpoints/auth/decorators/guards/auth.guard';

/**
 * Декоратор для настройки режима авторизации
 * @param mode - режим авторизации
 */
export const Auth = (mode: EAUTH_MODE) => SetMetadata(AUTH_MODE_KEY, mode);

/**
 * Публичный эндпоинт - авторизация не требуется
 */
export const Public = () => Auth(EAUTH_MODE.PUBLIC);

/**
 * Опциональная авторизация - публичный доступ, но пользователь может быть авторизован для статистики
 */
export const OptionalAuth = () => Auth(EAUTH_MODE.OPTIONAL);

/**
 * Требуется авторизация
 */
export const RequireAuth = () => Auth(EAUTH_MODE.AUTHENTICATED);

/**
 * Требуется авторизация + админские права
 */
export const RequireAdmin = () => Auth(EAUTH_MODE.ADMIN);
