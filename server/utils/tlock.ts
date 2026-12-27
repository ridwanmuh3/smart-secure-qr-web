import crypto from 'node:crypto'
import {
  timelockEncrypt,
  timelockDecrypt,
  HttpCachingChain,
  HttpChainClient,
  roundAt,
  Buffer as TlockBuffer,
} from 'tlock-js'

const CHAIN_HASH = '52db9ba70e0cc0f6eaf7803dd07447a1f5477735fd3f661792ba94600c84e971'
const DEFAULT_DRAND_BASES = [
  'https://api.drand.sh',
  'https://api2.drand.sh',
  'https://api3.drand.sh',
  'https://drand.cloudflare.com',
]

const CHAIN_INFO_TTL_MS = 60 * 60 * 1000 // 1 hour (chain params are immutable)
const DECRYPT_CACHE_TTL_MS = 60 * 1000   // 60 seconds (released beacons are immutable)
const DECRYPT_CACHE_MAX = 256

interface EndpointClient {
  url: string
  chain: HttpCachingChain
  client: HttpChainClient
}

let endpoints: EndpointClient[] | null = null
let activeEndpointIdx = 0

// Single-flight & caching state to avoid spamming public Drand relays
let cachedChainInfo: { info: any; expiresAt: number } | null = null
let inFlightChainInfo: Promise<any> | null = null
const inFlightDecrypts = new Map<string, Promise<Buffer>>()
const decryptCache = new Map<string, { plaintext: Buffer; expiresAt: number }>()

// Bounded concurrency semaphore to prevent burst rate-limiting on public Drand nodes
let activeDrandOps = 0
const waitQueue: Array<() => void> = []

function getMaxConcurrency(): number {
  const parsed = Number(process.env.NUXT_DRAND_MAX_CONCURRENCY ?? 4)
  return Number.isFinite(parsed) && parsed >= 1 ? Math.min(16, Math.floor(parsed)) : 4
}

async function withDrandSlot<T>(fn: () => Promise<T>): Promise<T> {
  const limit = getMaxConcurrency()
  if (activeDrandOps >= limit) {
    await new Promise<void>((resolve) => waitQueue.push(resolve))
  }
  activeDrandOps++
  try {
    return await fn()
  } finally {
    activeDrandOps--
    const next = waitQueue.shift()
    if (next) next()
  }
}

function resolveDrandUrls(): string[] {
  const envUrls = (process.env.NUXT_DRAND_URLS || '')
    .split(',')
    .map((u) => u.trim().replace(/\/+$/, ''))
    .filter(Boolean)
  const bases = envUrls.length > 0 ? envUrls : DEFAULT_DRAND_BASES
  return bases.map((base) => (base.endsWith(CHAIN_HASH) ? base : `${base}/${CHAIN_HASH}`))
}

/** Lazily initialize and reuse drand/tlock clients across official endpoints. */
function getEndpoints(): EndpointClient[] {
  if (!endpoints) {
    endpoints = resolveDrandUrls().map((url) => {
      const chain = new HttpCachingChain(url)
      const client = new HttpChainClient(chain)
      return { url, chain, client }
    })
  }
  return endpoints
}

function isRoundNotReleasedError(error: unknown): boolean {
  const msg = String((error as any)?.message || error || '').toLowerCase()
  return (
    msg.includes('too early') ||
    msg.includes('not yet published') ||
    msg.includes('round') && msg.includes('future') ||
    msg.includes('cannot decrypt')
  )
}

function isRateLimitError(error: unknown): boolean {
  const msg = String((error as any)?.message || error || '').toLowerCase()
  const status = (error as any)?.status || (error as any)?.statusCode
  return status === 429 || msg.includes('429') || msg.includes('rate limit') || msg.includes('too many requests')
}

async function sleep(ms: number): Promise<void> {
  await new Promise((r) => setTimeout(r, ms))
}

/** Execute an operation across Drand endpoints with failover and 429 backoff. */
async function callWithFailover<T>(op: (ep: EndpointClient) => Promise<T>): Promise<T> {
  const eps = getEndpoints()
  const startIdx = activeEndpointIdx % eps.length
  let lastError: unknown

  for (let attempt = 0; attempt < eps.length; attempt++) {
    const idx = (startIdx + attempt) % eps.length
    const ep = eps[idx]!
    try {
      const result = await withDrandSlot(() => op(ep))
      activeEndpointIdx = idx
      return result
    } catch (error) {
      lastError = error
      // Do NOT retry across endpoints when the round simply hasn't arrived yet.
      if (isRoundNotReleasedError(error)) {
        throw error
      }
      if (attempt < eps.length - 1 && isRateLimitError(error)) {
        const backoffMs = Math.min(1000, 100 * (attempt + 1))
        await sleep(backoffMs)
      }
    }
  }

  throw lastError
}

async function getChainInfoCached(): Promise<any> {
  const now = Date.now()
  if (cachedChainInfo && cachedChainInfo.expiresAt > now) {
    return cachedChainInfo.info
  }
  if (!inFlightChainInfo) {
    inFlightChainInfo = callWithFailover((ep) => ep.chain.info())
      .then((info) => {
        cachedChainInfo = { info, expiresAt: Date.now() + CHAIN_INFO_TTL_MS }
        return info
      })
      .finally(() => {
        inFlightChainInfo = null
      })
  }
  return inFlightChainInfo
}

function ciphertextKey(ciphertext: string): string {
  return crypto.createHash('sha256').update(ciphertext).digest('hex')
}

function setDecryptCache(key: string, plaintext: Buffer): void {
  if (decryptCache.size >= DECRYPT_CACHE_MAX) {
    const oldest = decryptCache.keys().next().value
    if (oldest !== undefined) decryptCache.delete(oldest)
  }
  decryptCache.set(key, {
    plaintext: Buffer.from(plaintext),
    expiresAt: Date.now() + DECRYPT_CACHE_TTL_MS,
  })
}

/**
 * Time-lock encrypt data so it can only be decrypted after `unlockTime`.
 * Uses cached chain info + single-flight deduplication to avoid spamming Drand.
 */
export async function tlockEncrypt(
  data: Buffer,
  unlockTime: Date,
): Promise<{ ciphertext: string; round: number }> {
  const chainInfo = await getChainInfoCached()
  const round = roundAt(unlockTime.getTime(), chainInfo)

  const ct = await callWithFailover((ep) =>
    timelockEncrypt(round, TlockBuffer.from(data), ep.client),
  )

  return {
    ciphertext: ct,
    round,
  }
}

/**
 * Decrypt time-locked ciphertext with in-flight deduplication, short-lived
 * immutable-beacon caching, concurrency throttling, and multi-endpoint failover.
 */
export async function tlockDecrypt(ciphertext: string): Promise<Buffer> {
  const key = ciphertextKey(ciphertext)
  const now = Date.now()
  const cached = decryptCache.get(key)
  if (cached && cached.expiresAt > now) {
    return Buffer.from(cached.plaintext)
  }

  const existing = inFlightDecrypts.get(key)
  if (existing) {
    const result = await existing
    return Buffer.from(result)
  }

  const promise = callWithFailover(async (ep) => {
    const plaintext = await timelockDecrypt(ciphertext, ep.client)
    return Buffer.from(plaintext)
  })
    .then((buf) => {
      setDecryptCache(key, buf)
      return buf
    })
    .finally(() => {
      inFlightDecrypts.delete(key)
    })

  inFlightDecrypts.set(key, promise)
  const result = await promise
  return Buffer.from(result)
}

/** Reset cached Drand clients and single-flight caches (tests only). */
export function resetTlockState(): void {
  endpoints = null
  activeEndpointIdx = 0
  cachedChainInfo = null
  inFlightChainInfo = null
  inFlightDecrypts.clear()
  decryptCache.clear()
}
