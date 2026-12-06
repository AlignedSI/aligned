import { lookup } from 'node:dns/promises'
import net from 'node:net'

export async function isPublicHttpUrl(raw: string) {
  let u: URL
  try { u = new URL(raw) } catch { return false }
  if (u.protocol !== 'https:') return false
  const { address } = await lookup(u.hostname)
  return net.isIP(address) !== 0 && !/^(10\.|127\.|169\.254\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|::1|fc|fd)/.test(address)
}
