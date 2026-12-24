import { expect, test } from 'vitest'
import { providerBody, providerKind, tenantOf } from '@/lib/setup'

const form = { tenant: ' 1111-2222 ', issuer: 'https://id.example.com/realms/x', client: ' abc ', secret: 's', expires: '2028-01-31' }

test('each choice becomes the settings the server saves', () => {
  expect(providerBody('microsoft', form)).toEqual({ issuer: 'https://login.microsoftonline.com/1111-2222/v2.0', client_id: 'abc', client_secret: 's', secret_expires: '2028-01-31' })
  expect(providerBody('google', form)).toEqual({ issuer: 'https://accounts.google.com', client_id: 'abc', client_secret: 's' })
  expect(providerBody('other', { ...form, secret: '', expires: '' })).toEqual({ issuer: 'https://id.example.com/realms/x', client_id: 'abc' })
})

test('a saved provider is recognized', () => {
  expect(providerKind('https://login.microsoftonline.com/1111/v2.0')).toBe('microsoft')
  expect(tenantOf('https://login.microsoftonline.com/1111/v2.0')).toBe('1111')
  expect(providerKind('https://accounts.google.com')).toBe('google')
  expect(providerKind('https://id.example.com')).toBe('other')
  expect(tenantOf('https://id.example.com')).toBe('')
})
