import type { Role } from './api'

export const ROLES: Role[] = ['admin', 'operator', 'viewer']

export const ROLE_LABEL: Record<Role, string> = {
  admin: 'Администратор',
  operator: 'Оператор',
  viewer: 'Наблюдатель',
}

export const ROLE_HINT: Record<Role, string> = {
  admin: 'все, включая пользователей и журнал',
  operator: 'запускает проверки и работает с находками',
  viewer: 'только просмотр',
}
