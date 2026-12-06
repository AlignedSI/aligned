import { createClient } from '@/lib/supabase/server'
import { limit } from '@/lib/ratelimit'
import { isPublicHttpUrl } from '@/lib/safe-url'

export async function GET(req: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })
  if (!(await limit(`preview:${user.id}`))) return new Response('Slow down', { status: 429 })
  const target = new URL(req.url).searchParams.get('url') ?? ''
  if (!(await isPublicHttpUrl(target))) return new Response('Bad url', { status: 400 })
  const res = await fetch(target, { redirect: 'manual', signal: AbortSignal.timeout(5000) })
  return new Response((await res.text()).slice(0, 2000))
}
