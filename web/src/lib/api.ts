import { QueryClient, useMutation, useQuery, useQueryClient, type QueryKey } from '@tanstack/react-query'
import type { Role, Settings, Whoami } from '@/api/types.gen'

export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.status = status
  }
}

// signedOut is set by the app: a 401 anywhere means the session ended.
let onSignedOut = () => {}
export function setSignedOutHandler(fn: () => void) {
  onSignedOut = fn
}

// api calls the admin API under /api with the session cookie. Changes carry
// X-St-Console, which a cross-site form cannot send.
export async function api<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  try {
    return await request<T>(method, '/api/v1' + path, body)
  } catch (err) {
    if (!(err instanceof ApiError && err.status === 401)) throw err
    onSignedOut()
    throw new ApiError(401, 'Your session has ended. Sign in again.')
  }
}

// request calls the server at any path; setup uses its own.
export async function request<T = unknown>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (method !== 'GET') headers['X-St-Console'] = '1'
  const init: RequestInit = { method, credentials: 'same-origin', headers }
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json'
    init.body = JSON.stringify(body)
  }
  let res: Response
  try {
    res = await fetch(path, init)
  } catch {
    throw new ApiError(0, 'The control plane could not be reached. Check your connection and try again.')
  }
  const type = res.headers.get('Content-Type') ?? ''
  const data = type.includes('json') ? await res.json().catch(() => null) : await res.text()
  if (!res.ok) {
    const msg = data && typeof data === 'object' && 'error' in data ? String(data.error) : `The request failed (${res.status}).`
    throw new ApiError(res.status, msg)
  }
  return data as T
}

export const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      refetchOnWindowFocus: true,
      retry: (n, err) => !(err instanceof ApiError && err.status >= 400 && err.status < 500) && n < 2,
    },
  },
})

// useGet reads a path; a null path waits.
export function useGet<T>(path: string | null, opts: { orNull404?: boolean; refetchInterval?: number } = {}) {
  return useQuery<T>({
    queryKey: ['GET', path],
    refetchInterval: opts.refetchInterval,
    enabled: path !== null,
    queryFn: async () => {
      try {
        return await api<T>('GET', path!)
      } catch (err) {
        if (opts.orNull404 && err instanceof ApiError && err.status === 404) return null as T
        throw err
      }
    },
  })
}

// useChange runs a change and then refreshes every read under the prefixes.
export function useChange<V, R = unknown>(fn: (v: V) => Promise<R>, refresh: string[]) {
  const qc = useQueryClient()
  return useMutation<R, ApiError, V>({
    mutationFn: fn,
    onSuccess: () =>
      Promise.all(
        refresh.map((prefix) =>
          qc.invalidateQueries({ predicate: (q) => keyPath(q.queryKey).startsWith(prefix) }),
        ),
      ),
  })
}

const keyPath = (k: QueryKey) => (typeof k[1] === 'string' ? k[1] : '')

export const enc = encodeURIComponent

export const RANK: Record<Role, number> = { viewer: 1, operator: 2, admin: 3 }
export const ROLES: Role[] = ['viewer', 'operator', 'admin']
export const roleLabel = (r: string) => ({ viewer: 'Viewer', operator: 'Operator', admin: 'Admin' })[r] ?? r

export interface Session {
  me: Whoami
  settings: Settings
  setSettings: (s: Settings) => void
  onReset: (to: string) => void // the server is resetting; to is its setup link
}

export const can = (me: Whoami, need: Role) => (RANK[me.role as Role] ?? 0) >= RANK[need]
export const isStaff = (me: Whoami) => !me.org

export const list = (s: string) =>
  s
    .split(/[\s,]+/)
    .map((x) => x.trim())
    .filter(Boolean)
