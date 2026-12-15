/* ApnaSeat API client — the Worker's own endpoints (app/edge/worker.mjs).
 *
 * Only used when the Worker answers /api/health with auth: true. Until the
 * Google client is configured the app stays local-first and none of this runs,
 * so the deployed build behaves exactly as it does today.
 */

export interface ApiTrip {
  id: string
  train: string
  date: string
  classCode: string
  coach: string
  berth: string
  berthType: string
  alias: string
  open: boolean
}

export interface ApiPeer {
  tripId: string
  classCode: string
  coach: string
  berth: string
  berthType: string
}

export interface ApiRequest {
  id: string
  status: string
  from?: ApiPeer
  to?: ApiPeer
}

export interface ApiHealth {
  ok: boolean
  auth: boolean
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  const res = await fetch(path, {
    credentials: 'same-origin',
    headers: init?.body ? { 'content-type': 'application/json' } : undefined,
    ...init,
  })
  if (!res.ok) throw new Error(`${path} failed: ${res.status}`)
  return (await res.json()) as T
}

/** True only when the Worker is deployed with Google sign-in configured. */
export async function apiHealth(): Promise<ApiHealth> {
  try {
    return await call<ApiHealth>('/api/health')
  } catch {
    return { ok: false, auth: false }
  }
}

export const apiMe = () => call<{ signedIn: boolean; email?: string }>('/api/me')

export const apiMyTrips = () => call<{ trips: ApiTrip[] }>('/api/trips')

export const apiCreateTrip = (input: {
  train: string
  date: string
  classCode: string
  coach: string
  berth: string
  berthType: string
}) => call<{ trip: ApiTrip }>('/api/trips', { method: 'POST', body: JSON.stringify(input) })

export const apiSetOpen = (tripId: string, open: boolean) =>
  call<{ trip: ApiTrip }>(`/api/trips/${tripId}/open`, { method: 'POST', body: JSON.stringify({ open }) })

export const apiBoard = (train: string, date: string) =>
  call<{ trips: ApiTrip[] }>(`/api/board?train=${encodeURIComponent(train)}&date=${encodeURIComponent(date)}`)

export const apiAskSwap = (fromTripId: string, toTripId: string) =>
  call<{ request: ApiRequest }>('/api/requests', {
    method: 'POST',
    body: JSON.stringify({ fromTripId, toTripId }),
  })

export const apiInbox = () => call<{ requests: ApiRequest[] }>('/api/inbox')

export const apiOutbox = () => call<{ sent: ApiRequest[] }>('/api/outbox')

export const apiAnswer = (requestId: string, status: 'accepted' | 'declined') =>
  call<{ request: ApiRequest }>(`/api/requests/${requestId}/answer`, {
    method: 'POST',
    body: JSON.stringify({ status }),
  })

export const apiSignOut = () => call<{ signedIn: boolean }>('/api/signout', { method: 'POST' })
