import { createClient } from '@/lib/supabase/server'

export async function PATCH(req: Request) {
  const supabase = await createClient()
  const { data: { user } } = await supabase.auth.getUser()
  if (!user) return new Response('Unauthorized', { status: 401 })
  const body = await req.json()
  await supabase.from('profiles').update(body).eq('id', user.id)
  return Response.json({ ok: true })
}
