import { Ratelimit } from '@upstash/ratelimit'
import { Redis } from '@upstash/redis'

export const limiter = new Ratelimit({ redis: Redis.fromEnv(), limiter: Ratelimit.slidingWindow(10, '1 m') })
export async function limit(key: string) {
  const { success } = await limiter.limit(key)
  return success
}
